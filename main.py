from fastapi import FastAPI
import uvicorn

app = FastAPI(
    title="Auth API",
    debug=True,
    description="API с тремя пользователями: пользователь, администратор, модератор")

if __name__ == '__main__':
    uvicorn.run("main:app", host="localhost")

import api