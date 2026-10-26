// =========================================================
// VERIFY OTP
// =========================================================

async function verifyResetOTP() {

    const emailElement =
        document.getElementById("resetEmail");

    const roleElement =
        document.getElementById("forgotRole");

    const otpElement =
        document.getElementById("resetOTP");


    if (!emailElement || !roleElement || !otpElement) {

        alert("OTP verification fields are missing.");

        return;
    }


    const email =
        emailElement.value.trim();

    const role =
        roleElement.value.trim();

    const otp =
        otpElement.value.trim();


    // -----------------------------
    // VALIDATION
    // -----------------------------

    if (!role) {

        alert(
            "Please select Customer or Technician."
        );

        return;
    }


    if (!email) {

        alert(
            "Please enter your registered email."
        );

        return;
    }


    if (!/^\d{6}$/.test(otp)) {

        alert(
            "Please enter the complete 6-digit OTP."
        );

        otpElement.focus();

        return;
    }


    // -----------------------------
    // SEND OTP TO FLASK
    // -----------------------------

    try {

        const formData =
            new URLSearchParams();


        formData.append(
            "email",
            email
        );


        formData.append(
            "role",
            role
        );


        formData.append(
            "otp",
            otp
        );


        const response =
            await fetch(
                "/verify-reset-otp",
                {
                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/x-www-form-urlencoded"
                    },

                    body: formData
                }
            );


        const result =
            await response.json();


        console.log(
            "VERIFY OTP RESPONSE:",
            result
        );


        // -----------------------------
        // ERROR
        // -----------------------------

        if (!result.success) {

            alert(
                result.message ||
                "Invalid OTP."
            );

            return;
        }


        // -----------------------------
        // OTP SUCCESS
        // -----------------------------

        alert(
            "OTP verified successfully."
        );


        const step2 =
            document.getElementById(
                "forgotStep2"
            );

        const step3 =
            document.getElementById(
                "forgotStep3"
            );


        if (step2) {

            step2.classList.add(
                "hidden"
            );

        }


        if (step3) {

            step3.classList.remove(
                "hidden"
            );

        }


        const newPassword =
            document.getElementById(
                "newPassword"
            );


        if (newPassword) {

            newPassword.focus();

        }


    } catch (error) {

        console.error(
            "VERIFY OTP ERROR:",
            error
        );


        alert(
            "Unable to verify OTP. Please try again."
        );

    }

}