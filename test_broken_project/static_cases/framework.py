"""Static-only FastAPI model fixture; never start this app."""
from fastapi import FastAPI, Query

app = FastAPI()

@app.get("/unsafe")
async def unsafe_route(expression: str = Query(...)):
    return eval(expression)  # GT: route

@app.get("/safe")
async def safe_route(expression: str = Query(...)):
    return eval("1+1")  # GT: safe_route
