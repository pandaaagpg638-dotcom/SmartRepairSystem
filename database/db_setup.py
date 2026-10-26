import mysql.connector

try:
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="SmartRepair@2026"
    )

    cursor = connection.cursor()

    cursor.execute("""
        CREATE DATABASE IF NOT EXISTS SmartRepairDB
    """)

    print("Database SmartRepairDB created successfully!")

    cursor.close()
    connection.close()

except mysql.connector.Error as error:
    print("Database creation failed:")
    print(error)