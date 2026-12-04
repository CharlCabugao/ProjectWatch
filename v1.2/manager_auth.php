<?php
// manager_auth.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_MGR_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class ManagerAuth {
    private PDO $pdo;
    private const SESSION_LIFETIME = 2592000;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function authenticate(): void {
        header('Content-Type: application/json');
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            $this->json(['status' => 'error', 'message' => 'POST method required.']);
        }

        $user       = trim($_POST['username'] ?? '');
        $pass       = trim($_POST['password'] ?? '');
        $forceLogin = (($_POST['force_login'] ?? '') === '1');

        if (!$user || !$pass) {
            $this->json(['status' => 'error', 'message' => 'Credentials required.']);
        }

        try {
            // 1. Dummy Bootstrap Account (only permitted if explicitly enabled by Super Admin, or before Super Admin is initialized)
            if ($user === 'admin_setup' && $pass === 'setup123') {
                $mgrCount = (int)$this->pdo->query("SELECT COUNT(*) FROM manager_accounts_tbl")->fetchColumn();
                $dummyStmt = $this->pdo->query("SELECT setting_value FROM system_settings_tbl WHERE setting_key = 'allow_dummy_account'");
                $isEnabled = ($dummyStmt->fetchColumn() === '1');

                $saStmt = $this->pdo->query("SELECT setting_value FROM system_settings_tbl WHERE setting_key = 'super_admin_initialized'");
                $saInitialized = ($saStmt->fetchColumn() === '1');

                if ($isEnabled || ($mgrCount === 0 && !$saInitialized)) {
                    $this->processManagerSession(0, 'admin_setup', $forceLogin, true);
                }

                $this->recordLog(null, 'MANAGER', 'LOGIN', 'FAILED', 'Dummy bootstrap login attempted while disabled');
                $this->json(['status' => 'error', 'message' => 'Dummy account is disabled. Please contact the Super Admin.']);
            }

            // 2. Standard Manager Login
            $stmt = $this->pdo->prepare("SELECT * FROM manager_accounts_tbl WHERE username = ? LIMIT 1");
            $stmt->execute([$user]);
            $mgr = $stmt->fetch();

            if ($mgr && password_verify($pass, $mgr['password'])) {
                $mgrId = (int)$mgr['manager_id'];
                $this->processManagerSession($mgrId, $mgr['username'], $forceLogin, false);
            }

            // 3. Deactivated Manager Check
            $deactStmt = $this->pdo->prepare("
                SELECT reason
                FROM deactivated_managers_tbl
                WHERE username = ?
                ORDER BY deactivated_at DESC
                LIMIT 1
            ");
            $deactStmt->execute([$user]);
            if ($deactRow = $deactStmt->fetch()) {
                $reason = $deactRow['reason'] ?: 'Deactivated by Super Admin.';
                $this->recordLog(null, 'MANAGER', 'LOGIN', 'FAILED', "Deactivated manager login attempt: $user");
                $this->json([
                    'status'  => 'error',
                    'message' => "Access Denied: Your manager account has been deactivated. Reason: {$reason} Please contact the Super Admin."
                ]);
            }

            $this->recordLog(null, 'MANAGER', 'LOGIN', 'FAILED', "Invalid manager credentials for: $user");
            $this->json(['status' => 'error', 'message' => 'Invalid manager credentials.']);
        } catch (Throwable $e) {
            error_log("Manager auth error: " . $e->getMessage());
            $this->json(['status' => 'error', 'message' => 'Authentication service error. Please try again.']);
        }
    }

    private function processManagerSession(int $id, string $username, bool $forceLogin, bool $isBootstrap): void {
        $sessStmt = $this->pdo->prepare("
            SELECT session_id, session_token,
                   (is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < 1800) AS session_active
            FROM manager_sessions_tbl
            WHERE manager_id = ?
            LIMIT 1
        ");
        $sessStmt->execute([$id]);
        $existing = $sessStmt->fetch();

        $incomingToken = trim((string)($_COOKIE['pwdb_mgr_token'] ?? ''));
        $isSameDevice  = false;

        if ($existing && !empty($existing['session_active']) && $incomingToken !== '' && !empty($existing['session_token'])) {
            if (hash_equals((string)$existing['session_token'], $incomingToken)) {
                $isSameDevice = true;
            }
        }

        if (!empty($existing['session_active']) && !$isSameDevice && !$forceLogin) {
            $this->recordLog($id, 'MANAGER', 'LOGIN', 'CONFLICT', "Manager session conflict for ID: $id");
            $this->json([
                'status'  => 'session_conflict',
                'message' => 'This manager account is currently active on another device or browser. Wait for it to log out, or force sign in to end that session.'
            ]);
        }

        $this->setSession($id, $username);

        $prefix = $isBootstrap ? 'Dummy bootstrap manager logged in' : 'Manager logged in';
        if ($isSameDevice) {
            $detail = "$prefix (reconnected from same device)";
        } elseif ($forceLogin && !empty($existing['session_active'])) {
            $detail = "$prefix (forced session takeover)";
        } else {
            $detail = $prefix;
        }

        $this->recordLog($id, 'MANAGER', 'LOGIN', 'SUCCESS', $detail);
        $this->json(['status' => 'redirect', 'url' => 'manager_page.php']);
    }

    private function setSession(int $id, string $username): void {
        $token = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare("
            INSERT INTO manager_sessions_tbl (manager_id, is_logged_in, session_token, last_active)
            VALUES (?, 1, ?, NOW())
            ON DUPLICATE KEY UPDATE is_logged_in = 1, session_token = VALUES(session_token), last_active = NOW()
        ");
        $stmt->execute([$id, $token]);

        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_mgr_token', $token, [
            'expires'  => time() + self::SESSION_LIFETIME,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);

        session_regenerate_id(true);
        $_SESSION['role']          = 'manager';
        $_SESSION['manager_id']    = $id;
        $_SESSION['username']      = $username;
        $_SESSION['session_token'] = $token;
    }

    private function recordLog(?int $accId, ?string $accType, string $action, string $status, ?string $details = null): void {
        try {
            $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
            $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            $stmt = $this->pdo->prepare("
                INSERT INTO user_logs_tbl (account_id, account_type, action, status, ip_address, user_agent, details, logged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
            ");
            $stmt->execute([$accId, $accType, $action, $status, $ip, $ua, $details]);
        } catch (Throwable $e) {
            error_log("Manager auth logging error: " . $e->getMessage());
        }
    }

    private function json(array $data): void {
        echo json_encode($data);
        exit;
    }
}

(new ManagerAuth($pdo))->authenticate();