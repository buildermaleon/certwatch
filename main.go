package main

import (
	"crypto/tls"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/mattn/go-sqlite3"
)

var db *sql.DB

// Certificate represents a monitored certificate
type Certificate struct {
	ID          string    `json:"id"`
	Domain     string    `json:"domain"`
	Port       int      `json:"port"`
	Issuer     string    `json:"issuer"`
	ValidFrom string    `json:"valid_from"`
	ValidTo   string    `json:"valid_to"`
	DaysLeft  int       `json:"days_left"`
	Status    string    `json:"status"`
	CreatedAt string    `json:"created_at"`
}

// InitDB initializes the database
func InitDB(path string) error {
	var err error
	db, err = sql.Open("sqlite3", path)
	if err != nil {
		return err
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS certificates (
			id TEXT PRIMARY KEY,
			domain TEXT NOT NULL,
			port INTEGER DEFAULT 443,
			issuer TEXT,
			valid_from TEXT,
			valid_to TEXT,
			days_left INTEGER,
			status TEXT,
			created_at TEXT NOT NULL
		);
		
		CREATE TABLE IF NOT EXISTS certificate_history (
			id TEXT PRIMARY KEY,
			certificate_id TEXT NOT NULL,
			checked_at TEXT NOT NULL,
			status TEXT,
			days_left INTEGER,
			FOREIGN KEY (certificate_id) REFERENCES certificates(id)
		);
	`)
	return err
}

func generateID() string {
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
}

// CheckCertificate fetches certificate info from a domain
func CheckCertificate(domain string, port int) (*Certificate, error) {
	addr := fmt.Sprintf("%s:%d", domain, port)
	
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}

	cert := state.PeerCertificates[0]
	validTo := cert.NotAfter
	daysLeft := int(time.Until(validTo) / (24 * time.Hour))

	status := "valid"
	if daysLeft < 0 {
		status = "expired"
	} else if daysLeft < 7 {
		status = "critical"
	} else if daysLeft < 30 {
		status = "warning"
	}

	issuer := "Unknown"
	if len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}

	return &Certificate{
		Domain:     domain,
		Port:       port,
		Issuer:     issuer,
		ValidFrom:  cert.NotBefore.Format(time.RFC3339),
		ValidTo:    validTo.Format(time.RFC3339),
		DaysLeft:   daysLeft,
		Status:     status,
		CreatedAt:  time.Now().Format(time.RFC3339),
	}, nil
}

// Handlers

func listCertificates(c *gin.Context) {
	rows, err := db.Query("SELECT id, domain, port, issuer, valid_from, valid_to, days_left, status, created_at FROM certificates ORDER BY days_left ASC")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	var certs []Certificate
	for rows.Next() {
		var cert Certificate
		err := rows.Scan(&cert.ID, &cert.Domain, &cert.Port, &cert.Issuer, &cert.ValidFrom, &cert.ValidTo, &cert.DaysLeft, &cert.Status, &cert.CreatedAt)
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	c.JSON(http.StatusOK, certs)
}

func addCertificate(c *gin.Context) {
	var input struct {
		Domain string `json:"domain" binding:"required"`
		Port   int    `json:"port"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if input.Port == 0 {
		input.Port = 443
	}

	// Check the certificate
	cert, err := CheckCertificate(input.Domain, input.Port)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Failed to fetch certificate: %v", err)})
		return
	}

	cert.ID = generateID()
	cert.CreatedAt = time.Now().Format(time.RFC3339)

	_, err = db.Exec(
		"INSERT INTO certificates (id, domain, port, issuer, valid_from, valid_to, days_left, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		cert.ID, cert.Domain, cert.Port, cert.Issuer, cert.ValidFrom, cert.ValidTo, cert.DaysLeft, cert.Status, cert.CreatedAt,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, cert)
}

func deleteCertificate(c *gin.Context) {
	id := c.Param("id")
	db.Exec("DELETE FROM certificate_history WHERE certificate_id = ?", id)
	db.Exec("DELETE FROM certificates WHERE id = ?", id)
	c.JSON(http.StatusOK, gin.H{"message": "Certificate deleted"})
}

func checkCertificate(c *gin.Context) {
	id := c.Param("id")

	var domain string
	var port int
	err := db.QueryRow("SELECT domain, port FROM certificates WHERE id = ?", id).Scan(&domain, &port)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}

	cert, err := CheckCertificate(domain, port)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to check certificate: %v", err)})
		return
	}

	// Update certificate
	db.Exec(
		"UPDATE certificates SET issuer = ?, valid_from = ?, valid_to = ?, days_left = ?, status = ? WHERE id = ?",
		cert.Issuer, cert.ValidFrom, cert.ValidTo, cert.DaysLeft, cert.Status, id,
	)

	// Record history
	historyID := generateID()
	db.Exec(
		"INSERT INTO certificate_history (id, certificate_id, checked_at, status, days_left) VALUES (?, ?, ?, ?, ?)",
		historyID, id, time.Now().Format(time.RFC3339), cert.Status, cert.DaysLeft,
	)

	c.JSON(http.StatusOK, cert)
}

func checkAllCertificates(c *gin.Context) {
	rows, err := db.Query("SELECT id, domain, port FROM certificates")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	type result struct {
		ID     string       `json:"id"`
		Domain string       `json:"domain"`
		Cert  *Certificate `json:"certificate,omitempty"`
		Error string       `json:"error,omitempty"`
	}

	var results []result
	for rows.Next() {
		var id, domain string
		var port int
		rows.Scan(&id, &domain, &port)

		r := result{ID: id, Domain: domain}
		cert, err := CheckCertificate(domain, port)
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Cert = cert
			// Update in DB
			db.Exec(
				"UPDATE certificates SET issuer = ?, valid_from = ?, valid_to = ?, days_left = ?, status = ? WHERE id = ?",
				cert.Issuer, cert.ValidFrom, cert.ValidTo, cert.DaysLeft, cert.Status, id,
			)
		}
		results = append(results, r)
	}

	c.JSON(http.StatusOK, results)
}

func getAlerts(c *gin.Context) {
	days := c.DefaultQuery("days", "30")
	var threshold int
	fmt.Sscanf(days, "%d", &threshold)

	rows, err := db.Query("SELECT id, domain, port, days_left, status FROM certificates WHERE days_left <= ? ORDER BY days_left ASC", threshold)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	type Alert struct {
		Domain   string `json:"domain"`
		Port     int    `json:"port"`
		DaysLeft int    `json:"days_left"`
		Status   string `json:"status"`
		Message  string `json:"message"`
	}

	var alerts []Alert
	for rows.Next() {
		var a Alert
		rows.Scan(&a.Domain, &a.Port, &a.DaysLeft, &a.Status)

		switch {
		case a.DaysLeft < 0:
			a.Message = fmt.Sprintf("Certificate for %s has EXPIRED!", a.Domain)
		case a.DaysLeft < 7:
			a.Message = fmt.Sprintf("CRITICAL: Certificate for %s expires in %d days", a.Domain, a.DaysLeft)
		case a.DaysLeft < 30:
			a.Message = fmt.Sprintf("WARNING: Certificate for %s expires in %d days", a.Domain, a.DaysLeft)
		}
		alerts = append(alerts, a)
	}

	c.JSON(http.StatusOK, alerts)
}

func healthCheck(c *gin.Context) {
	rows, err := db.Query("SELECT COUNT(*) FROM certificates WHERE status IN ('critical', 'expired')")
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"healthy": false, "error": err.Error()})
		return
	}
	defer rows.Close()

	var count int
	rows.Next()
	rows.Scan(&count)

	healthy := count == 0
	c.JSON(http.StatusOK, gin.H{
		"healthy":       healthy,
		"critical_count": count,
		"message":       "All certificates OK" ,
	})
}

func main() {
	port := flag.Int("port", 8080, "Server port")
	dbPath := flag.String("db", "./data/certwatch.db", "Database path")
	flag.Parse()

	// Create data directory
	dir := strings.TrimSuffix(*dbPath, "/certwatch.db")
	os.MkdirAll(dir, 0755)

	if err := InitDB(*dbPath); err != nil {
		log.Fatal("Failed to init database:", err)
	}
	defer db.Close()

	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"name":    "CertWatch",
			"version": "1.0.0",
			"status":  "running",
		})
	})

	api := r.Group("/api")
	{
		api.GET("/certificates", listCertificates)
		api.POST("/certificates", addCertificate)
		api.DELETE("/certificates/:id", deleteCertificate)
		api.POST("/certificates/:id/check", checkCertificate)
		api.POST("/certificates/check-all", checkAllCertificates)
		api.GET("/alerts", getAlerts)
		api.GET("/health", healthCheck)
	}

	addr := fmt.Sprintf(":%d", *port)
	log.Printf("CertWatch starting on %s", addr)
	if err := r.Run(addr); err != nil {
		log.Fatal("Server error:", err)
	}
}
