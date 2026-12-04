<?php
// index.php
ini_set('session.gc_maxlifetime', '2592000');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class UserLoginGate {
    private PDO $pdo;
    private const IDLE_TIMEOUT_SECONDS = 1800; // 30 minutes
    private bool $sessionExpiredNotice = false;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handleGate(): void {
        if (isset($_GET['expired']) && $_GET['expired'] === '1') {
            $this->sessionExpiredNotice = true;
        }

        $hasSessionData = isset($_SESSION['role'], $_SESSION['user_id'], $_SESSION['session_token'])
                          && $_SESSION['role'] === 'user';

        if ($hasSessionData) {
            $uid   = (int)$_SESSION['user_id'];
            $token = (string)$_SESSION['session_token'];

            try {
                $stmt = $this->pdo->prepare("
                    SELECT is_logged_in, session_token,
                           COALESCE(TIMESTAMPDIFF(SECOND, last_active, NOW()), 0) AS idle_seconds
                    FROM user_sessions_tbl
                    WHERE user_id = ?
                    LIMIT 1
                ");
                $stmt->execute([$uid]);
                $sess = $stmt->fetch();

                if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], $token)) {
                    if ((int)$sess['idle_seconds'] < self::IDLE_TIMEOUT_SECONDS) {
                        $this->pdo->prepare("UPDATE user_sessions_tbl SET last_active = NOW() WHERE user_id = ?")->execute([$uid]);
                        header("Location: user_page.php");
                        exit;
                    }

                    $this->invalidateUserSession($uid, $token);
                    $this->sessionExpiredNotice = true;
                }
            } catch (Throwable $e) {
                error_log("User session check error: " . $e->getMessage());
            }
        }

        $deviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
        if ($deviceToken !== '') {
            try {
                $tokenStmt = $this->pdo->prepare("
                    SELECT s.user_id, s.session_token, u.username,
                           COALESCE(TIMESTAMPDIFF(SECOND, s.last_active, NOW()), 0) AS idle_seconds
                    FROM user_sessions_tbl s
                    JOIN user_accounts_tbl u ON s.user_id = u.user_id
                    WHERE s.session_token = ?
                      AND s.is_logged_in = 1
                    LIMIT 1
                ");
                $tokenStmt->execute([$deviceToken]);
                $recovered = $tokenStmt->fetch();

                if ($recovered) {
                    $uid = (int)$recovered['user_id'];
                    if ((int)$recovered['idle_seconds'] < self::IDLE_TIMEOUT_SECONDS) {
                        session_regenerate_id(true);
                        $_SESSION['role']          = 'user';
                        $_SESSION['user_id']       = $uid;
                        $_SESSION['username']      = $recovered['username'];
                        $_SESSION['session_token'] = $recovered['session_token'];

                        $this->pdo->prepare("UPDATE user_sessions_tbl SET last_active = NOW() WHERE user_id = ?")->execute([$uid]);
                        header("Location: user_page.php");
                        exit;
                    }

                    $this->invalidateUserSession($uid, (string)$recovered['session_token']);
                    $this->sessionExpiredNotice = true;
                } else {
                    $this->expireDeviceCookie();
                }
            } catch (Throwable $e) {
                error_log("Persistent token recovery error: " . $e->getMessage());
            }
        }

        $this->purgePhpUserSession();
    }

    public function hasExpiredNotice(): bool {
        return $this->sessionExpiredNotice;
    }

    private function invalidateUserSession(int $userId, string $token): void {
        try {
            $this->pdo->prepare("
                UPDATE user_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE user_id = ? AND session_token = ?
            ")->execute([$userId, $token]);
        } catch (Throwable $e) {
            error_log("Idle session invalidation error: " . $e->getMessage());
        }
        $this->expireDeviceCookie();
        $this->purgePhpUserSession();
    }

    private function expireDeviceCookie(): void {
        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_user_token', '', [
            'expires'  => time() - 86400,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }

    private function purgePhpUserSession(): void {
        if (isset($_SESSION['role']) && $_SESSION['role'] === 'user') {
            $_SESSION = [];
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_unset();
                session_destroy();
            }
        }
    }
}

$loginGate = new UserLoginGate($pdo);
$loginGate->handleGate();
$showExpiredNotice = $loginGate->hasExpiredNotice();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PWDB Portal | Barangay San Miguel</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; color: #0f172a; }
        .card { background: #ffffff; width: 100%; max-width: 440px; border-radius: 14px; box-shadow: 0 20px 45px rgba(0, 0, 0, 0.35); overflow: hidden; border: 1px solid #e2e8f0; }
        .portal-banner { background: #0f172a; color: #f8fafc; padding: 20px 24px; text-align: center; }
        .portal-banner h1 { font-size: 20px; font-weight: 800; letter-spacing: -0.3px; }
        .portal-banner p { font-size: 12px; color: #94a3b8; margin-top: 4px; }
        .tabs { display: flex; border-bottom: 1px solid #e2e8f0; background: #f8fafc; }
        .tab-btn { flex: 1; padding: 14px; border: none; background: transparent; cursor: pointer; font-weight: 700; font-size: 13px; color: #64748b; transition: 0.2s; border-bottom: 2px solid transparent; }
        .tab-btn.active { background: #ffffff; color: #2563eb; border-bottom-color: #2563eb; }
        .form-content { padding: 24px; }
        .form-group { margin-bottom: 14px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #334155; margin-bottom: 5px; text-transform: uppercase; letter-spacing: 0.3px; }
        input, textarea { width: 100%; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; background: #f8fafc; color: #0f172a; transition: 0.15s; }
        input:focus, textarea:focus { outline: none; border-color: #2563eb; background: #fff; box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12); }
        .btn-primary { width: 100%; padding: 12px; background: #2563eb; color: #fff; border: none; border-radius: 8px; font-size: 14px; font-weight: 700; cursor: pointer; transition: 0.15s; }
        .btn-primary:hover { background: #1d4ed8; }
        .btn-primary:disabled { opacity: 0.65; cursor: not-allowed; }
        .btn-secondary { width: 100%; padding: 10px; background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; margin-top: 8px; }
        .btn-secondary:hover { background: #e2e8f0; }
        .forgot-row { text-align: right; margin: -6px 0 15px 0; }
        .btn-link { background: none; border: none; color: #2563eb; font-size: 13px; font-weight: 600; cursor: pointer; padding: 0; }
        .btn-link:hover { text-decoration: underline; }
        .alert { display: none; padding: 12px; border-radius: 8px; margin-bottom: 15px; font-size: 13px; line-height: 1.45; }
        .alert.error { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
        .alert.success { background: #f0fdf4; color: #15803d; border: 1px solid #bbf7d0; }
        .alert.warning { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
    </style>
</head>
<body>

<div class="card">
    <div class="portal-banner">
        <h1>PWDB Citizen Portal</h1>
        <p>Barangay San Miguel Public Works &amp; Infrastructure Reporting</p>
    </div>
    <div class="tabs">
        <button type="button" class="tab-btn active" id="tabSignIn" onclick="portal.switchTab('signin')">Sign In</button>
        <button type="button" class="tab-btn" id="tabRegister" onclick="portal.switchTab('register')">Register</button>
    </div>

    <div class="form-content">
        <div id="alertBox" class="alert<?= $showExpiredNotice ? ' warning' : '' ?>"<?= $showExpiredNotice ? ' style="display: block;"' : '' ?>><?= $showExpiredNotice ? 'Your session expired due to inactivity. Please sign in again.' : '' ?></div>

        <form id="signInForm" onsubmit="portal.handleSignIn(event)">
            <input type="hidden" name="action" value="login">
            <div class="form-group"><label>Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group"><label>Password</label><input type="password" name="password" required></div>
            <div class="forgot-row">
                <button type="button" class="btn-link" onclick="portal.switchTab('forgot')">Forgot Password?</button>
            </div>
            <button type="submit" class="btn-primary" id="btnSignInSubmit">Sign In</button>
        </form>

        <form id="registerForm" style="display: none;" onsubmit="portal.handleRegister(event)">
            <input type="hidden" name="action" value="register">
            <div class="form-group"><label>First Name</label><input type="text" name="fname" required></div>
            <div class="form-group"><label>Last Name</label><input type="text" name="lname" required></div>
            <div class="form-group"><label>Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group"><label>Password</label><input type="password" name="password" required></div>
            <div class="form-group"><label>Address</label><textarea name="address" rows="2" required></textarea></div>
            <button type="submit" class="btn-primary" id="btnRegisterSubmit">Submit Registration</button>
        </form>

        <form id="forgotPasswordForm" style="display: none;" onsubmit="portal.handleForgotPassword(event)">
            <input type="hidden" name="action" value="forgot_password">
            <p style="font-size: 13px; color: #64748b; margin-bottom: 15px; line-height: 1.45;">
                Enter your account details and new password. A manager must enable password reset for your account first (valid for 10 minutes).
            </p>
            <div class="form-group"><label>First Name</label><input type="text" name="fname" required></div>
            <div class="form-group"><label>Last Name</label><input type="text" name="lname" required></div>
            <div class="form-group"><label>Username</label><input type="text" name="username" required autocomplete="off"></div>
            <div class="form-group"><label>New Password</label><input type="password" name="new_password" minlength="8" required></div>
            <div class="form-group"><label>Confirm New Password</label><input type="password" name="confirm_password" minlength="8" required></div>
            <button type="submit" class="btn-primary" id="btnForgotSubmit">Reset Password</button>
            <button type="button" class="btn-secondary" onclick="portal.switchTab('signin')">Back to Sign In</button>
        </form>
    </div>
</div>

<script>
class AuthPortal {
    constructor() {
        this.alertBox = document.getElementById('alertBox');
        this.signInBtn = document.getElementById('btnSignInSubmit');
        this.registerBtn = document.getElementById('btnRegisterSubmit');
        this.forgotBtn = document.getElementById('btnForgotSubmit');
        this.bindTelemetry();
    }

    switchTab(tab, shouldClearAlert = true) {
        if (shouldClearAlert) this.clearAlert();
        const isSignIn = tab === 'signin';
        const isRegister = tab === 'register';
        const isForgot = tab === 'forgot';

        document.getElementById('tabSignIn').classList.toggle('active', isSignIn);
        document.getElementById('tabRegister').classList.toggle('active', isRegister);
        document.getElementById('signInForm').style.display = isSignIn ? 'block' : 'none';
        document.getElementById('registerForm').style.display = isRegister ? 'block' : 'none';
        document.getElementById('forgotPasswordForm').style.display = isForgot ? 'block' : 'none';
    }

    showAlert(msg, type = 'error') {
        this.alertBox.className = `alert ${type}`;
        this.alertBox.textContent = msg;
        this.alertBox.style.display = 'block';
    }

    clearAlert() {
        this.alertBox.style.display = 'none';
        this.alertBox.textContent = '';
    }

    async postForm(formData) {
        try {
            const res = await fetch('auth_handler.php', { method: 'POST', body: formData });
            return await res.json();
        } catch (e) {
            return { status: 'error', message: 'Could not connect to server.' };
        }
    }

    async handleRegister(e) {
        e.preventDefault();
        this.clearAlert();
        if (this.registerBtn) {
            this.registerBtn.disabled = true;
            this.registerBtn.textContent = 'Submitting...';
        }

        const data = await this.postForm(new FormData(e.target));
        this.showAlert(data.message, data.status === 'success' ? 'success' : 'error');
        if (data.status === 'success') e.target.reset();

        if (this.registerBtn) {
            this.registerBtn.disabled = false;
            this.registerBtn.textContent = 'Submit Registration';
        }
    }

    async handleSignIn(e) {
        e.preventDefault();
        this.clearAlert();
        if (this.signInBtn) {
            this.signInBtn.disabled = true;
            this.signInBtn.textContent = 'Signing In...';
        }

        await this.submitAuth(new FormData(document.getElementById('signInForm')));

        if (this.signInBtn) {
            this.signInBtn.disabled = false;
            this.signInBtn.textContent = 'Sign In';
        }
    }

    async handleForgotPassword(e) {
        e.preventDefault();
        this.clearAlert();

        const fd = new FormData(e.target);
        if (fd.get('new_password') !== fd.get('confirm_password')) {
            this.showAlert('Passwords do not match.', 'error');
            return;
        }

        if (this.forgotBtn) {
            this.forgotBtn.disabled = true;
            this.forgotBtn.textContent = 'Resetting...';
        }

        const data = await this.postForm(fd);
        this.showAlert(data.message, data.status === 'success' ? 'success' : 'error');

        if (data.status === 'success') {
            e.target.reset();
            this.switchTab('signin', false);
        }

        if (this.forgotBtn) {
            this.forgotBtn.disabled = false;
            this.forgotBtn.textContent = 'Reset Password';
        }
    }

    async submitAuth(formData) {
        const data = await this.postForm(formData);
        if (data.status === 'redirect') {
            window.location.href = data.url;
        } else if (data.status === 'session_conflict') {
            this.showAlert(data.message, 'warning');
        } else {
            this.showAlert(data.message, 'error');
        }
    }

    bindTelemetry() {
        document.addEventListener('click', (e) => {
            const el = e.target.closest('button, a, input[type="submit"]');
            if (!el) return;
            const payload = new FormData();
            payload.append('action', 'log_click');
            payload.append('element_name', 'INDEX: ' + (el.innerText.trim() || el.id || el.name || el.tagName));
            navigator.sendBeacon('auth_handler.php', payload);
        });
    }
}

const portal = new AuthPortal();
</script>
</body>
</html>