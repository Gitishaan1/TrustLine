const http = require("http");

const PORT = process.env.PORT || 8200;

const products = [
    { id: 1, name: "Laptop", price: 45000 },
    { id: 2, name: "Headphones", price: 1500 },
    { id: 3, name: "Keyboard", price: 2000 }
];

const server = http.createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");

    if (req.url === "/health") {
        res.end(JSON.stringify({ status: "healthy" }));
    } else if (req.url === "/products") {
        res.end(JSON.stringify({ products }));
    } else {
        res.statusCode = 404;
        res.end(JSON.stringify({ error: "Not found" }));
    }
});

server.listen(PORT, "0.0.0.0", () => {
    console.log(`VulnMart Web running on port ${PORT}`);
});
