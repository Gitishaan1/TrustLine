package main

import (
	"encoding/json"
	"log"
	"net/http"
)

type InventoryItem struct {
	ProductID int `json:"product_id"`
	Stock     int `json:"stock"`
}

var inventory = []InventoryItem{
	{ProductID: 1, Stock: 20},
	{ProductID: 2, Stock: 50},
	{ProductID: 3, Stock: 35},
}

func main() {
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	})

	http.HandleFunc("/inventory", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(inventory)
	})

	log.Println("VulnMart Inventory running on port 8202")
	log.Fatal(http.ListenAndServe(":8202", nil))
}
