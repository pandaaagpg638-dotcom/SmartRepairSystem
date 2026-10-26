import mysql.connector

try:

    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="SmartRepair@2026",
        database="SmartRepairDB"
    )

    cursor = connection.cursor()

    # =========================
    # USERS TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            full_name VARCHAR(100) NOT NULL,
            email VARCHAR(150) NOT NULL UNIQUE,
            phone VARCHAR(20) NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role ENUM('customer', 'technician') NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # =========================
    # CUSTOMER TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS customers (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            city VARCHAR(100),
            pincode VARCHAR(10),
            address TEXT,

            FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # TECHNICIAN TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS technicians (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            experience VARCHAR(50),
            skills TEXT,
            specialization VARCHAR(200),
            service_area VARCHAR(200),
            availability VARCHAR(50),
            service_charge DECIMAL(10,2),

            FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # DEVICES TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INT AUTO_INCREMENT PRIMARY KEY,
            customer_id INT NOT NULL,
            device_type VARCHAR(100) NOT NULL,
            brand VARCHAR(100),
            model VARCHAR(100),
            serial_number VARCHAR(100),
            purchase_date DATE,

            FOREIGN KEY (customer_id)
            REFERENCES customers(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # REPAIR SERVICES TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS repair_services (
            id INT AUTO_INCREMENT PRIMARY KEY,
            service_name VARCHAR(150) NOT NULL,
            category VARCHAR(100) NOT NULL,
            description TEXT,
            base_price DECIMAL(10,2),
            estimated_time VARCHAR(100),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # =========================
    # REPAIR REQUESTS TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS repair_requests (
            id INT AUTO_INCREMENT PRIMARY KEY,
            customer_id INT NOT NULL,
            device_id INT NOT NULL,
            technician_id INT,
            service_id INT,
            problem_description TEXT,
            status ENUM(
                'Pending',
                'Accepted',
                'In Progress',
                'Completed',
                'Cancelled'
            ) DEFAULT 'Pending',
            requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (customer_id)
            REFERENCES customers(id)
            ON DELETE CASCADE,

            FOREIGN KEY (device_id)
            REFERENCES devices(id)
            ON DELETE CASCADE,

            FOREIGN KEY (technician_id)
            REFERENCES technicians(id)
            ON DELETE SET NULL,

            FOREIGN KEY (service_id)
            REFERENCES repair_services(id)
            ON DELETE SET NULL
        )
    """)

    # =========================
    # APPOINTMENTS TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS appointments (
            id INT AUTO_INCREMENT PRIMARY KEY,
            repair_request_id INT NOT NULL,
            appointment_date DATE NOT NULL,
            appointment_time TIME NOT NULL,
            status VARCHAR(50) DEFAULT 'Scheduled',

            FOREIGN KEY (repair_request_id)
            REFERENCES repair_requests(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # PAYMENTS TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS payments (
            id INT AUTO_INCREMENT PRIMARY KEY,
            repair_request_id INT NOT NULL,
            amount DECIMAL(10,2) NOT NULL,
            payment_method VARCHAR(50),
            payment_status VARCHAR(50) DEFAULT 'Pending',
            transaction_id VARCHAR(150),
            paid_at TIMESTAMP NULL,

            FOREIGN KEY (repair_request_id)
            REFERENCES repair_requests(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # REVIEWS TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reviews (
            id INT AUTO_INCREMENT PRIMARY KEY,
            customer_id INT NOT NULL,
            technician_id INT NOT NULL,
            repair_request_id INT NOT NULL,
            rating INT NOT NULL,
            review_text TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (customer_id)
            REFERENCES customers(id)
            ON DELETE CASCADE,

            FOREIGN KEY (technician_id)
            REFERENCES technicians(id)
            ON DELETE CASCADE,

            FOREIGN KEY (repair_request_id)
            REFERENCES repair_requests(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # NOTIFICATIONS TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            title VARCHAR(200),
            message TEXT,
            is_read BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)

    # =========================
    # PASSWORD RESET TABLE
    # =========================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_resets (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            otp VARCHAR(10) NOT NULL,
            expires_at DATETIME NOT NULL,
            verified BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)

    connection.commit()

    print("======================================")
    print("All database tables created successfully!")
    print("Database: SmartRepairDB")
    print("======================================")

    cursor.close()
    connection.close()

except mysql.connector.Error as error:

    print("Database table creation failed:")
    print(error)