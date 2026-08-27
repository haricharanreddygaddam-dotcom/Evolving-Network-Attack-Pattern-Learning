import sqlite3

DB_NAME = "database/cyber_ai.db"


def get_connection():
    return sqlite3.connect(DB_NAME)