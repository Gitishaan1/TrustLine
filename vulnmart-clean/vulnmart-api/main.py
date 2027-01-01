from fastapi import FastAPI

app = FastAPI(
    title="VulnMart API",
    description="Demo shopping API for the TrustLine security lab",
    version="0.1.0"
)

products = [
    {"id": 1, "name": "Laptop", "price": 45000},
    {"id": 2, "name": "Headphones", "price": 1500},
    {"id": 3, "name": "Keyboard", "price": 2000}
]


@app.get("/")
def home():
    return {"message": "Welcome to VulnMart API"}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/products")
def get_products():
    return {"products": products}


@app.get("/products/{product_id}")
def get_product(product_id: int):
    for product in products:
        if product["id"] == product_id:
            return product

    return {"error": "Product not found"}
