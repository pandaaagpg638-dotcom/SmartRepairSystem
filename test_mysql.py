import mysql.connector

try:
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="SmartRepair@2026"
    )

    if connection.is_connected():
        print("MySQL connected successfully!")

    connection.close()

except mysql.connector.Error as error:
    print("MySQL connection failed:")
    print(error)