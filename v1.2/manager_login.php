<?php
// manager_login.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_MGR_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class ManagerLoginGate {
    private PDO $pdo;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handleGate(): void {
        // 1. Check existing in-memory PHP session
        $hasSessionData = isset($_SESSION['role'], $_SESSION['manager_id'], $_SESSION['session_token'])
                          && $_SESSION['role'] === 'manager';

        if ($hasSessionData) {
            try {
                $stmt = $this->pdo->prepare("SELECT is_logged_in, session_token FROM manager_sessions_tbl WHERE manager_id = ? LIMIT 1");
                $stmt->execute([(int)$_SESSION['manager_id']]);
                $sess = $stmt->fetch();

                if ($sess && (int)$sess['is_logged_in'] === 1 && hash_equals((string)$sess['session_token'], (string)$_SESSION['session_token'])) {
                    $this->pdo->prepare("UPDATE manager_sessions_tbl SET last_active = NOW() WHERE manager_id = ?")->execute([(int)$_SESSION['manager_id']]);
                    header("Location: manager_page.php");
                    exit;
                }
            } catch (Throwable $e) {
                error_log("Manager session check error: " . $e->getMessage());
            }
        }

        // 2. Recover session using persistent device cookie if PHP session was cleared/restarted
        $deviceToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));
        if ($deviceToken !== '') {
            try {
                $tokenStmt = $this->pdo->prepare("
                    SELECT s.manager_id, s.session_token, m.username
                    FROM manager_sessions_tbl s
                    LEFT JOIN manager_accounts_tbl m ON s.manager_id = m.manager_id
                    WHERE s.session_token = ?
                      AND s.is_logged_in = 1
                      AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 2592000
                    LIMIT 1
                ");
                $tokenStmt->execute([$deviceToken]);
                $recovered = $tokenStmt->fetch();

                if ($recovered) {
                    $mgrId = (int)$recovered['manager_id'];
                    $username = $mgrId === 0 ? 'admin_setup' : (string)($recovered['username'] ?? '');

                    if ($username !== '') {
                        session_regenerate_id(true);
                        $_SESSION['role']          = 'manager';
                        $_SESSION['manager_id']    = $mgrId;
                        $_SESSION['username']      = $username;
                        $_SESSION['session_token'] = $recovered['session_token'];

                        $this->pdo->prepare("UPDATE manager_sessions_tbl SET last_active = NOW() WHERE manager_id = ?")->execute([$mgrId]);
                        header("Location: manager_page.php");
                        exit;
                    }
                }
            } catch (Throwable $e) {
                error_log("Manager token recovery error: " . $e->getMessage());
            }

            // Token was invalid/superseded — clear stale cookie
            $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
            setcookie('pwdb_mgr_token', '', [
                'expires'  => time() - 86400,
                'path'     => '/',
                'domain'   => '',
                'secure'   => $isSecure,
                'httponly' => true,
                'samesite' => 'Lax'
            ]);
        }

        // 3. Purge stale manager session data
        if (isset($_SESSION['role']) && $_SESSION['role'] === 'manager') {
            $_SESSION = [];
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_unset();
                session_destroy();
            }
        }
    }
}

(new ManagerLoginGate($pdo))->handleGate();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PWDB Portal | Manager Login</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: #1e272e; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; }
        .card { background: #fff; width: 100%; max-width: 410px; border-radius: 12px; box-shadow: 0 12px 30px rgba(0,0,0,0.5); padding: 30px; }
        .brand { text-align: center; margin-bottom: 25px; }
        .brand h2 { color: #0066cc; margin-bottom: 5px; font-size: 24px; }
        .brand span { background: #6c5ce7; color: #fff; font-size: 11px; padding: 3px 8px; border-radius: 4px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.3px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; font-size: 13px; font-weight: 600; color: #333; margin-bottom: 5px; }
        input { width: 100%; padding: 12px; border: 1px solid #ccc; border-radius: 6px; font-size: 14px; }
        input:focus { outline: none; border-color: #6c5ce7; box-shadow: 0 0 0 3px rgba(108,92,231,0.12); }
        .btn-primary { width: 100%; padding: 12px; background: #6c5ce7; color: #fff; border: none; border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer; transition: 0.2s; margin-top: 10px; }
        .btn-primary:hover { background: #5641e5; }
        .btn-primary:disabled { opacity: 0.65; cursor: not-allowed; }
        .btn-warning { width: 100%; padding: 10px; background: #e17055; color: #fff; border: none; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; transition: 0.2s; margin-top: 8px; }
        .btn-warning:hover { background: #d63031; }
        .alert { display: none; padding: 12px; border-radius: 6px; margin-bottom: 15px; font-size: 13px; text-align: center; background: #ffe6e6; color: #d63031; border: 1px solid #fab1a0; line-height: 1.4; }
        .alert.warning { background: #fff3cd; color: #856404; border-color: #ffeeba; }
        .footer-links { text-align: center; margin-top: 20px; font-size: 12px; display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #eee; padding-top: 15px; }
        .footer-links a { color: #666; text-decoration: none; font-weight: 600; }
        .footer-links a:hover { color: #0066cc; text-decoration: underline; }
        .footer-links a.sadmin-link { color: #0f4c81; font-weight: 700; }
    </style>
</head>
<body>

<div class="card">
    <div class="brand">
        <h2>PWDB Portal</h2>
        <span>Manager Command Center</span>
    </div>
    <div id="alertBox" class="alert"></div>
    <form id="managerLoginForm" onsubmit="mgrAuth.submitLogin(event, false)">
        <div class="form-group"><label>Manager Username</label><input type="text" name="username" required autocomplete="off"></div>
        <div class="form-group"><label>Password</label><input type="password" name="password" required></div>
        <button type="submit" class="btn-primary" id="btnManagerLogin">Secure Log In</button>
        <button type="button" class="btn-warning" id="btnForceLogin" style="display:none;" onclick="mgrAuth.forceLogin()">Force Log In (End Other Session)</button>
    </form>
    <div class="footer-links">
        <a href="index.php">&larr; Citizen Portal</a>
        <a href="super_admin_login.php" class="sadmin-link">Super Admin &rarr;</a>
    </div>
</div>

<script>
class ManagerLoginController {
    constructor() {
        this.form = document.getElementById('managerLoginForm');
        this.alertBox = document.getElementById('alertBox');
        this.submitBtn = document.getElementById('btnManagerLogin');
        this.forceBtn = document.getElementById('btnForceLogin');
    }

    async submitLogin(e, force = false) {
        if (e) e.preventDefault();
        this.alertBox.style.display = 'none';
        this.alertBox.className = 'alert';
        this.forceBtn.style.display = 'none';

        if (this.submitBtn) {
            this.submitBtn.disabled = true;
            this.submitBtn.textContent = force ? 'Taking Over Session...' : 'Signing In...';
        }

        try {
            const fd = new FormData(this.form);
            if (force) fd.append('force_login', '1');

            const res = await fetch('manager_auth.php', { method: 'POST', body: fd });
            const data = await res.json();

            if (data.status === 'redirect') {
                window.location.href = data.url;
                return;
            }

            if (data.status === 'session_conflict') {
                this.alertBox.className = 'alert warning';
                this.alertBox.textContent = data.message || 'Active session detected elsewhere.';
                this.alertBox.style.display = 'block';
                this.forceBtn.style.display = 'block';
            } else {
                this.alertBox.textContent = data.message || 'Login failed.';
                this.alertBox.style.display = 'block';
            }
        } catch {
            this.alertBox.textContent = 'Connection error. Please try again.';
            this.alertBox.style.display = 'block';
        }

        if (this.submitBtn) {
            this.submitBtn.disabled = false;
            this.submitBtn.textContent = 'Secure Log In';
        }
    }

    forceLogin() {
        this.submitLogin(null, true);
    }
}
const mgrAuth = new ManagerLoginController();
</script>
</body>
</html>