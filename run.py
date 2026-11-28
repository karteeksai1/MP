"""Launch from the project root with python3 run.py."""
import uvicorn
if __name__ == "__main__":
    uvicorn.run("casetrace.main:app", host="127.0.0.1", port=8000)
