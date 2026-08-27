from database.db import get_connection


def create_tables():

    conn = get_connection()

    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events(

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            time TEXT,

            ip TEXT,

            attack TEXT,

            score INTEGER,

            action TEXT

        )
    """)

    conn.commit()

    conn.close()


if __name__ == "__main__":
    create_tables()