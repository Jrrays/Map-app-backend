package databaseutils

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	"github.com/alexedwards/argon2id"
	_ "github.com/go-sql-driver/mysql"
)

type User struct {
	ID       string
	Username string
	Password string
}

func OpenDatabaseConnection(dbuser, dbpass, dbaddr, dbport, dbname string) *sql.DB {

	if dbuser == "" || dbpass == "" || dbaddr == "" || dbport == "" || dbname == "" {
		log.Fatalf("Could not open database connection (missing env variables): %s, %s, %s, %s, %s", dbuser, dbpass, dbaddr, dbport, dbname)
	}

	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?charset=utf8mb4&parseTime=true&loc=Local", dbuser, dbpass, dbaddr, dbport, dbname)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Fatalln("Error while opening database connection:", err)
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(25)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		log.Fatalln("Could not connect to database:", err)
	}
	return db
}

// Query the user from database and validate the password provided
func FindUserByUsername(ctx context.Context, db *sql.DB, username, password string) (*User, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var u User

	err := db.QueryRowContext(queryCtx, "SELECT userid, username, password FROM ass WHERE username = ?", username).
		Scan(&u.ID, &u.Username, &u.Password)
	if err != nil {
		return nil, err
	}

	match, err := argon2id.ComparePasswordAndHash(password, u.Password)
	if err != nil {
		log.Fatalln("Error while comparing passwords:", err)
	}

	if !match {
		return nil, argon2id.ErrInvalidHash
	}

	return &u, nil
}
