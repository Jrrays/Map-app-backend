package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"map-app-backend/databaseutils"
	"net/http"
	"time"

	"os"

	"github.com/golang-jwt/jwt/v5"
	_ "github.com/joho/godotenv/autoload"
)

var (
	jwtSecret = []byte(os.Getenv("JWT_SECRET"))
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Server struct {
	db        *sql.DB
	jwtSecret []byte
}

func (s *Server) loginHandler(w http.ResponseWriter, r *http.Request) {

	//Check if the method == POST
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	//Prevent auth response caching
	w.Header().Set("Cache-Control", "no-store")

	//Parse and limit the request body size
	r.Body = http.MaxBytesReader(w, r.Body, 1048576)
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request payload", http.StatusBadRequest)
		return
	}

	//Fetch user from database and compare provided password against stored hash
	var user *databaseutils.User

	user, err := databaseutils.FindUserByUsername(r.Context(), s.db, req.Username, req.Password)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	//Create the JWT with standard registered claims
	expirationTime := time.Now().Add(24 * time.Hour) //Valid 24 hours
	claims := jwt.RegisteredClaims{
		Subject:   user.ID,
		ExpiresAt: jwt.NewNumericDate(expirationTime),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString((jwtSecret))
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	//Set the JWT in a secure HttpOnly cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "auth_token",
		Value:    tokenString,
		Path:     "/",
		Expires:  expirationTime,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func main() {
	var dbuser = os.Getenv("DB_USERNAME")
	var dbpass = os.Getenv("DB_PASSWORD")
	var dbaddr = os.Getenv("DB_ADDRESS")
	var dbport = os.Getenv("DB_PORT")
	var dbname = os.Getenv("DB_NAME")

	db := databaseutils.OpenDatabaseConnection(dbuser, dbpass, dbaddr, dbport, dbname)

	srv := Server{
		db:        db,
		jwtSecret: jwtSecret,
	}

	srvPort := os.Getenv("SERVER_PORT")
	srvAddr := ":" + srvPort

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", srv.loginHandler)

	log.Println("Server listening port", srvPort)
	if err := http.ListenAndServe(srvAddr, mux); err != nil {
		log.Fatalln("Server failed to start, err")
	}
}
