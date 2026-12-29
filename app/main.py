from fastapi import FastAPI


app = FastAPI(title="DocuLock", version="0.1.0")

@app.get("/")
async def status():
    return({"status": "ok"})