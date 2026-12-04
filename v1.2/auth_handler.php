<?php
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class AuthHandler {
    private PDO $pdo;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function handle(): void {
        header('Content-Type: application/json');
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            $this->json(['status' => 'error', 'message' => 'Invalid request method.']);
        }

        match ($_POST['action'] ?? '') {
            'register'        => $this->register(),
            'login'           => $this->login(),
            'forgot_password' => $this->forgotPassword(),
            'log_click'       => $this->logClick(),
            default           => $this->json(['status' => 'error', 'message' => 'Invalid action.'])
        };
    }

    public function recordLog(?int $accId, ?string $accType, string $action, string $status, ?string $details = null): void {
        try {
            $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
            $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
            $stmt = $this->pdo->prepare("
                INSERT INTO user_logs_tbl (account_id, account_type, action, status, ip_address, user_agent, details, logged_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
            ");
            $stmt->execute([$accId, $accType, $action, $status, $ip, $ua, $details]);
        } catch (Throwable $e) {
            error_log("Logging error: " . $e->getMessage());
        }
    }

    private function register(): void {
        $fname = trim($_POST['fname'] ?? '');
        $lname = trim($_POST['lname'] ?? '');
        $user  = trim($_POST['username'] ?? '');
        $pass  = trim($_POST['password'] ?? '');
        $addr  = trim($_POST['address'] ?? '');

        if (!$fname || !$lname || !$user || !$pass || !$addr) {
            $this->json(['status' => 'error', 'message' => 'All fields are required.']);
        }

        if (strtolower($user) === 'admin_setup') {
            $this->json(['status' => 'error', 'message' => 'That username is reserved. Please choose another.']);
        }

        $tables = [
            'pending_registrations_tbl' => 'id',
            'user_accounts_tbl'         => 'user_id',
            'manager_accounts_tbl'      => 'manager_id',
            'super_admin_accounts_tbl'  => 'super_admin_id',
            'deactivated_accounts_tbl'  => 'id',
            'deactivated_managers_tbl'  => 'id'
        ];

        foreach ($tables as $tbl => $col) {
            $stmt = $this->pdo->prepare("SELECT $col FROM $tbl WHERE username = ? LIMIT 1");
            $stmt->execute([$user]);
            if ($stmt->fetch()) {
                $this->recordLog(null, null, 'REGISTER', 'FAILED', "Username taken: $user");
                $this->json(['status' => 'error', 'message' => 'That username is already taken. Please choose another.']);
            }
        }

        $hash = password_hash($pass, PASSWORD_BCRYPT);
        $stmt = $this->pdo->prepare("
            INSERT INTO pending_registrations_tbl (fname, lname, username, password, address, submitted_at) 
            VALUES (?, ?, ?, ?, ?, NOW())
        ");
        $stmt->execute([$fname, $lname, $user, $hash, $addr]);

        $this->recordLog(null, null, 'REGISTER', 'SUCCESS', "Registration submitted for: $user");
        $this->json(['status' => 'success', 'message' => 'Registration submitted! Your account is pending manager approval.']);
    }

    private function login(): void {
        $user = trim($_POST['username'] ?? '');
        $pass = trim($_POST['password'] ?? '');

        if (!$user || !$pass) {
            $this->json(['status' => 'error', 'message' => 'Username and password are required.']);
        }

        // 1. Active User Account
        $stmt = $this->pdo->prepare("SELECT * FROM user_accounts_tbl WHERE username = ? LIMIT 1");
        $stmt->execute([$user]);
        if ($userRow = $stmt->fetch()) {
            if (password_verify($pass, $userRow['password'])) {
                $this->processUserSession($userRow);
            }
        }

        // 2. Deactivated Account Check
        $this->checkAccountState(
            "SELECT reason FROM deactivated_accounts_tbl WHERE username = ? ORDER BY deactivated_at DESC LIMIT 1",
            [$user],
            "Access Denied: Your account has been deactivated. Contact a manager if you wish to request account recovery. Reason: "
        );

        // 3. Pending Account Check
        $this->checkAccountState(
            "SELECT id FROM pending_registrations_tbl WHERE username = ? LIMIT 1",
            [$user],
            "Registration Pending: Your account is awaiting review and approval by a manager.",
            false
        );

        // 4. Rejected Account Check
        $this->checkAccountState(
            "SELECT reason FROM rejected_registrations_tbl WHERE username = ? ORDER BY rejected_at DESC LIMIT 1",
            [$user],
            "Registration Rejected: Your application was rejected. Reason: "
        );

        // 5. Fallthrough
        $this->recordLog(null, null, 'LOGIN', 'FAILED', "Invalid credentials for: $user");
        $this->json(['status' => 'error', 'message' => 'Invalid username or password.']);
    }

    private function forgotPassword(): void {
        $fname       = trim($_POST['fname'] ?? '');
        $lname       = trim($_POST['lname'] ?? '');
        $username    = trim($_POST['username'] ?? '');
        $newPassword = trim($_POST['new_password'] ?? '');
        $confirmPass = trim($_POST['confirm_password'] ?? '');

        if ($fname === '' || $lname === '' || $username === '' || $newPassword === '' || $confirmPass === '') {
            $this->json(['status' => 'error', 'message' => 'All fields are required.']);
        }

        if (strlen($newPassword) < 8) {
            $this->json(['status' => 'error', 'message' => 'New password must be at least 8 characters long.']);
        }

        if ($newPassword !== $confirmPass) {
            $this->json(['status' => 'error', 'message' => 'Passwords do not match.']);
        }

        $stmt = $this->pdo->prepare("
            SELECT user_id, username,
                   COALESCE(TIMESTAMPDIFF(SECOND, NOW(), password_reset_expires_at), 0) AS seconds_left
            FROM user_accounts_tbl
            WHERE username = ?
              AND LOWER(TRIM(fname)) = LOWER(?)
              AND LOWER(TRIM(lname)) = LOWER(?)
            LIMIT 1
        ");
        $stmt->execute([$username, $fname, $lname]);
        $user = $stmt->fetch();

        if (!$user) {
            $this->recordLog(null, null, 'FORGOT_PASSWORD', 'FAILED', "No account match for username: $username");
            $this->json([
                'status'  => 'error',
                'message' => 'No active account matched that first name, last name, and username.'
            ]);
        }

        $uid = (int)$user['user_id'];

        if ((int)$user['seconds_left'] <= 0) {
            $this->recordLog($uid, 'USER', 'FORGOT_PASSWORD', 'DENIED', "Reset not permitted or expired for: {$user['username']}");
            $this->json([
                'status'  => 'error',
                'message' => 'Password reset is not permitted or your 10-minute window has expired. Please contact a manager.'
            ]);
        }

        $hash = password_hash($newPassword, PASSWORD_BCRYPT);
        $this->pdo->beginTransaction();
        try {
            $upd = $this->pdo->prepare("
                UPDATE user_accounts_tbl
                SET password = ?, password_reset_expires_at = NULL
                WHERE user_id = ?
                  AND password_reset_expires_at IS NOT NULL
                  AND password_reset_expires_at > NOW()
            ");
            $upd->execute([$hash, $uid]);

            if ($upd->rowCount() !== 1) {
                throw new RuntimeException('Your 10-minute reset window expired or was already used.');
            }

            $this->pdo->prepare("
                UPDATE user_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE user_id = ?
            ")->execute([$uid]);

            $this->pdo->prepare("
                INSERT INTO user_notifications_tbl (user_id, title, message, is_read, created_at)
                VALUES (?, 'Password Reset Successful', 'Your password was updated via the Forgot Password page.', 0, NOW())
            ")->execute([$uid]);

            $this->pdo->commit();

            $this->recordLog($uid, 'USER', 'FORGOT_PASSWORD', 'SUCCESS', "Password reset completed for: {$user['username']}");
            $this->json([
                'status'  => 'success',
                'message' => 'Password updated successfully! You may now sign in with your new password.'
            ]);
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->recordLog($uid, 'USER', 'FORGOT_PASSWORD', 'FAILED', $e->getMessage());
            $this->json(['status' => 'error', 'message' => $e->getMessage()]);
        }
    }

    private function processUserSession(array $userRow): void {
        $uid = (int)$userRow['user_id'];
        $sessStmt = $this->pdo->prepare("
            SELECT session_id, session_token, (is_logged_in = 1 AND TIMESTAMPDIFF(SECOND, last_active, NOW()) < 1800) AS session_active 
            FROM user_sessions_tbl WHERE user_id = ? LIMIT 1
        ");
        $sessStmt->execute([$uid]);
        $session = $sessStmt->fetch();

        $incomingDeviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
        $isSameDevice = false;

        if ($session && !empty($session['session_active']) && $incomingDeviceToken !== '' && !empty($session['session_token'])) {
            if (hash_equals((string)$session['session_token'], $incomingDeviceToken)) {
                $isSameDevice = true;
            }
        }

        if (!empty($session['session_active']) && !$isSameDevice) {
            $this->recordLog($uid, 'USER', 'LOGIN', 'CONFLICT', "Session conflict for user ID: $uid (different device)");
            $this->json([
                'status'  => 'session_conflict',
                'message' => 'Your account is currently logged into another device. Please logout of that device first!'
            ]);
        }

        $token = bin2hex(random_bytes(32));
        $sql = $session
            ? "UPDATE user_sessions_tbl SET is_logged_in = 1, session_token = ?, last_active = NOW() WHERE user_id = ?"
            : "INSERT INTO user_sessions_tbl (session_token, user_id, is_logged_in, last_active) VALUES (?, ?, 1, NOW())";
        $this->pdo->prepare($sql)->execute([$token, $uid]);

        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_user_token', $token, [
            'expires'  => time() + 2592000,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);

        $logNote = $isSameDevice ? 'User logged in (reconnected from same device)' : 'User logged in';
        $this->recordLog($uid, 'USER', 'LOGIN', 'SUCCESS', $logNote);

        session_regenerate_id(true);
        $_SESSION['role']          = 'user';
        $_SESSION['user_id']       = $uid;
        $_SESSION['username']      = $userRow['username'];
        $_SESSION['session_token'] = $token;

        $this->json(['status' => 'redirect', 'url' => 'user_page.php']);
    }

    private function checkAccountState(string $sql, array $params, string $messagePrefix, bool $appendValue = true): void {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        if ($row = $stmt->fetch()) {
            $detail = $appendValue ? ($row['reason'] ?? '') : '';
            $this->recordLog(null, null, 'LOGIN', 'FAILED', $messagePrefix . $detail);
            $this->json(['status' => 'error', 'message' => $messagePrefix . $detail]);
        }
    }

    private function logClick(): void {
        $element = trim($_POST['element_name'] ?? 'Unknown');
        $accId   = $_SESSION['user_id'] ?? $_SESSION['manager_id'] ?? $_SESSION['super_admin_id'] ?? null;
        $accType = isset($_SESSION['role']) ? strtoupper($_SESSION['role']) : null;
        $this->recordLog($accId, $accType, 'CLICK', 'SUCCESS', "Clicked: $element");
        $this->json(['status' => 'ok']);
    }

    private function json(array $data): void {
        echo json_encode($data);
        exit;
    }
}

(new AuthHandler($pdo))->handle();