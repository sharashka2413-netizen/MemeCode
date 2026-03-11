from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import psycopg2
from passlib.hash import bcrypt

app = FastAPI()

conn = psycopg2.connect(
    dbname="myapp",
    user="myuser",
    password="mypassword",
    host="127.0.0.1"
)

class User(BaseModel):
    login: str
    password: str

@app.post("/register")
def register(user: User):
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE login=%s", (user.login,))
    if cur.fetchone():
        raise HTTPException(400, "User already exists")

    hashed = bcrypt.hash(user.password)
    cur.execute("INSERT INTO users (login, password_hash) VALUES (%s, %s)",
                (user.login, hashed))
    conn.commit()
    return {"status": "ok"}

@app.post("/login")
def login(user: User):
    cur = conn.cursor()
    cur.execute("SELECT password_hash FROM users WHERE login=%s", (user.login,))
    row = cur.fetchone()
    if not row or not bcrypt.verify(user.password, row[0]):
        raise HTTPException(401, "Invalid credentials")
    return {"status": "ok"}
