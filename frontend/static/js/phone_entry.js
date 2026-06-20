
<script>
    let targetedPhoneNumber = "";
    let targetedBackupEmail = "";

    function getCookie(name) {
        let cookieValue = null;
        if (document.cookie && document.cookie !== '') {
            const cookies = document.cookie.split(';');
            for (let i = 0; i < cookies.length; i++) {
                const cookie = cookies[i].trim();
                if (cookie.substring(0, name.length + 1) === (name + '=')) {
                    cookieValue = decodeURIComponent(cookie.substring(name.length + 1));
                    break;
                }
            }
        }
        return cookieValue || '{{ csrf_token }}';
    }

    function showAlert(message, isError = true) {
        const alertBox = document.getElementById('ui-alert');
        const alertMsg = document.getElementById('ui-alert-msg');
        alertMsg.innerText = message;
        alertBox.classList.remove('hidden');
        if(!isError) {
            alertBox.classList.remove('bg-red-500/10', 'border-red-500/20', 'text-red-400');
            alertBox.classList.add('bg-green-500/10', 'border-green-500/20', 'text-green-400');
        } else {
            alertBox.classList.add('bg-red-500/10', 'border-red-500/20', 'text-red-400');
            alertBox.classList.remove('bg-green-500/10', 'border-green-500/20', 'text-green-400');
        }
    }

    function dismissAlert() {
        document.getElementById('ui-alert').classList.add('hidden');
    }

    // Step 1: Request Phone OTP
    async function dispatchPhoneOTP() {
        const phoneInput = document.getElementById('input-phone').value.replace(/[^0-9]/g, '');
        const nextBtn = document.getElementById('btn-phone-next');
        
        if (!phoneInput || phoneInput.length < 7) {
            showAlert("Please enter a valid phone number.");
            return;
        }

        dismissAlert();
        nextBtn.disabled = true;
        document.getElementById('btn-text').innerText = "Processing...";

        try {
            const response = await fetch('/api/auth/register/request/', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCookie('csrftoken')
                },
                body: JSON.stringify({ phone_number: phoneInput })
            });

            const data = await response.json();

            if (response.ok) {
                targetedPhoneNumber = phoneInput;
                document.getElementById('otp-subtext').innerText = `We've sent an activation code to ${phoneInput}`;
                
                document.getElementById('view-phone').classList.replace('block', 'hidden');
                document.getElementById('view-otp').classList.replace('hidden', 'block');
                
                document.getElementById('dot-1').classList.replace('bg-[#5288c1]', 'bg-[#24303f]');
                document.getElementById('dot-2').classList.replace('bg-[#24303f]', 'bg-[#5288c1]');
            } else {
                showAlert(data.error || "Failed to dispatch verification code.");
            }
        } catch (err) {
            showAlert("Network communication failure.");
        } finally {
            nextBtn.disabled = false;
            document.getElementById('btn-text').innerText = "Next";
        }
    }

    // Step 2: Verify Phone OTP
    async function verifyReceivedOTP() {
        const otpInput = document.getElementById('input-otp').value.replace(/[^0-9]/g, '');
        if (otpInput.length < 5) {
            showAlert("Please provide the complete verification code.");
            return;
        }

        dismissAlert();

        try {
            const response = await fetch('/api/auth/register/verify/', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCookie('csrftoken')
                },
                body: JSON.stringify({
                    phone_number: targetedPhoneNumber,
                    otp: otpInput
                })
            });

            const data = await response.json();

            if (response.ok) {
                localStorage.setItem('access_token', data.tokens.access);
                localStorage.setItem('refresh_token', data.tokens.refresh);

                showAlert("Phone authorized! Moving to security configuration step...", false);
                
                setTimeout(() => {
                    dismissAlert();
                    document.getElementById('view-otp').classList.replace('block', 'hidden');
                    document.getElementById('view-email-setup').classList.replace('hidden', 'block');
                }, 1000);
            } else {
                showAlert(data.error || "Invalid verification code.");
            }
        } catch (err) {
            showAlert("Network error reading authentication payload.");
        }
    }

    // Step 3: Add Backup Email
    async function dispatchEmail2FA() {
        const emailInput = document.getElementById('input-backup-email').value.trim();
        const authToken = localStorage.getItem('access_token');

        if (!emailInput || !emailInput.includes('@')) {
            showAlert("Please enter a valid email address.");
            return;
        }

        if (!authToken) {
            showAlert("Session missing access credentials. Please restart login.");
            return;
        }

        dismissAlert();

        try {
            const response = await fetch('/api/auth/2fa/add-email/', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCookie('csrftoken'),
                    'Authorization': `Bearer ${authToken}`
                },
                body: JSON.stringify({ backup_email: emailInput })
            });

            const data = await response.json();

            if (response.ok) {
                targetedBackupEmail = emailInput;
                document.getElementById('email-subtext').innerText = `Enter code sent to ${emailInput}`;
                showAlert("Verification OTP sent to backup email account.", false);
                
                setTimeout(() => {
                    dismissAlert();
                    document.getElementById('view-email-setup').classList.replace('block', 'hidden');
                    document.getElementById('view-email-verify').classList.replace('hidden', 'block');
                }, 1000);
            } else {
                showAlert(data.error || "Failed to save backup email.");
            }
        } catch (err) {
            showAlert("Network communication failure link failed.");
        }
    }

    // Step 4: Verify Email OTP Token
    async function verifyEmail2FA() {
        const emailOtpInput = document.getElementById('input-email-otp').value.replace(/[^0-9]/g, '');
        const authToken = localStorage.getItem('access_token');

        if (!emailOtpInput) {
            showAlert("Please enter the confirmation code.");
            return;
        }

        dismissAlert();

        try {
            const response = await fetch('/api/auth/2fa/verify/', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': getCookie('csrftoken'),
                    'Authorization': `Bearer ${authToken}`
                },
                body: JSON.stringify({
                    email: targetedBackupEmail,
                    otp: emailOtpInput
                })
            });

            const data = await response.json();

            if (response.ok) {
                showAlert("Backup email verified successfully! Synchronization online.", false);
                document.getElementById('dot-2').classList.replace('bg-[#5288c1]', 'bg-[#24303f]');
                document.getElementById('dot-3').classList.replace('bg-[#24303f]', 'bg-[#5288c1]');
                
                setTimeout(() => {
                    window.location.href = '/api/auth/register-ui/';
                }, 1500);
            } else {
                showAlert(data.error || "The confirmation code is invalid or has expired.");
            }
        } catch (err) {
            showAlert("Error writing 2FA data verification token streams.");
        }
    }

    function revertToPhoneView() {
        dismissAlert();
        document.getElementById('view-otp').classList.replace('block', 'hidden');
        document.getElementById('view-phone').classList.replace('hidden', 'block');
        document.getElementById('dot-2').classList.replace('bg-[#5288c1]', 'bg-[#24303f]');
        document.getElementById('dot-1').classList.replace('bg-[#24303f]', 'bg-[#5288c1]');
    }
</script>
{% endblock %}