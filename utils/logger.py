from datetime import datetime


def write_log(response):

    with open("logs/security.log", "a") as f:

        f.write(

            f"{datetime.now()} | "

            f"{response['ip']} | "

            f"{response['attack']} | "

            f"{response['score']} | "

            f"{response['action']}\n"

        )