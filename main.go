package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"map-app-backend/databaseutils"
	"net/http"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	_ "github.com/joho/godotenv/autoload"
)

var (
	jwtSecret = []byte(os.Getenv("JWT_SECRET"))
)

type ContextKey string

const userIDContextKey ContextKey = "userID"

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Server struct {
	db        *sql.DB
	jwtSecret []byte
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("auth_token")
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		claims := &jwt.RegisteredClaims{}
		token, err := jwt.ParseWithClaims(
			cookie.Value,
			claims,
			func(token *jwt.Token) (any, error) {
				if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, errors.New("Unexpected signing method")
				}
				return s.jwtSecret, nil
			},
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		)
		if err != nil || !token.Valid || claims.Subject == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		}
		ctx := context.WithValue(r.Context(), userIDContextKey, claims.Subject)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func userIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(userIDContextKey).(string)
	return id, ok && id != ""
}

func (s *Server) meHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	userID, ok := userIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}

	resp, err := databaseutils.QueryResponseUser(r.Context(), s.db, userID)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		log.Fatalln("Error while querying by userID:", err)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Println("Error while encoding ME response:", err)
	}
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

	user, err := databaseutils.QueryUserByUsername(r.Context(), s.db, req.Username, req.Password)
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

	var responseUser = databaseutils.ResponseUser{
		ID:       user.ID,
		Username: user.Username,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(responseUser); err != nil {
		log.Println("Error while encoding response", err)
	}
}

func (s *Server) logoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}

	w.Header().Set("Cache-Control", "no-store")

	http.SetCookie(w, &http.Cookie{
		Name:     "auth_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]string{"message": "Logged out"}); err != nil {
		log.Println("Error while encoding logout response:", err)
	}
}

func enableCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		//Hardcoded Access-Control-Allow-Origin value. Maybe fix this later.
		w.Header().Set("Access-Control-Allow-Origin", "http://localhost:5173")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Add("Vary", "Origin")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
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
	mux.HandleFunc("POST /api/login", srv.loginHandler)
	mux.HandleFunc("POST /api/logout", srv.logoutHandler)
	mux.Handle("GET /api/me", srv.requireAuth(http.HandlerFunc(srv.meHandler)))

	log.Println("Server listening port", srvPort)
	if err := http.ListenAndServe(srvAddr, enableCORS(mux)); err != nil {
		log.Fatalln("Server failed to start, err")
	}
}
