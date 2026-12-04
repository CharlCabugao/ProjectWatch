<?php
// user_page.php
ini_set('session.gc_maxlifetime', '2592000');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';
require_once 'SanMiguelBoundary.php';

class UserPageController {
    private PDO $pdo;
    private array $currentUser = [];
    private array $postTypes   = [];
    private const IDLE_TIMEOUT_SECONDS = 1800; // 30 minutes

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
        $this->validateSession();
        $this->loadData();
    }

    private function validateSession(): void {
        if (!isset($_SESSION['role'], $_SESSION['user_id'], $_SESSION['session_token']) || $_SESSION['role'] !== 'user') {
            $deviceToken = trim((string)($_COOKIE['pwdb_user_token'] ?? ''));
            if ($deviceToken === '') {
                $this->redirectToLogin(false);
            }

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

            if (!$recovered) {
                $this->expireDeviceCookie();
                $this->redirectToLogin(false);
            }

            if ((int)$recovered['idle_seconds'] >= self::IDLE_TIMEOUT_SECONDS) {
                $this->invalidateUserSession((int)$recovered['user_id'], (string)$recovered['session_token']);
                $this->redirectToLogin(true);
            }

            session_regenerate_id(true);
            $_SESSION['role']          = 'user';
            $_SESSION['user_id']       = (int)$recovered['user_id'];
            $_SESSION['username']      = $recovered['username'];
            $_SESSION['session_token'] = $recovered['session_token'];
        }

        $uid   = (int)$_SESSION['user_id'];
        $token = (string)$_SESSION['session_token'];

        $stmt = $this->pdo->prepare("
            SELECT session_token, is_logged_in,
                   COALESCE(TIMESTAMPDIFF(SECOND, last_active, NOW()), 0) AS idle_seconds
            FROM user_sessions_tbl
            WHERE user_id = ?
            LIMIT 1
        ");
        $stmt->execute([$uid]);
        $sess = $stmt->fetch();

        if (!$sess || (int)$sess['is_logged_in'] !== 1 || !hash_equals((string)$sess['session_token'], $token)) {
            $this->expireDeviceCookie();
            $this->redirectToLogin(false);
        }

        if ((int)$sess['idle_seconds'] >= self::IDLE_TIMEOUT_SECONDS) {
            $this->invalidateUserSession($uid, $token);
            $this->redirectToLogin(true);
        }

        $this->pdo->prepare("UPDATE user_sessions_tbl SET last_active = NOW() WHERE user_id = ?")->execute([$uid]);
    }

    private function invalidateUserSession(int $userId, string $token): void {
        try {
            $this->pdo->prepare("
                UPDATE user_sessions_tbl
                SET is_logged_in = 0, session_token = NULL
                WHERE user_id = ? AND session_token = ?
            ")->execute([$userId, $token]);
        } catch (Throwable $e) {
            error_log("User page idle termination error: " . $e->getMessage());
        }
        $this->expireDeviceCookie();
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

    private function redirectToLogin(bool $expired): void {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_unset();
            session_destroy();
        }
        header('Location: index.php' . ($expired ? '?expired=1' : ''));
        exit;
    }

    private function loadData(): void {
        $stmt = $this->pdo->prepare("SELECT user_id, fname, lname, username, address, created_at FROM user_accounts_tbl WHERE user_id = ? LIMIT 1");
        $stmt->execute([(int)$_SESSION['user_id']]);
        $this->currentUser = $stmt->fetch() ?: [];
        if (!$this->currentUser) {
            header("Location: logout.php?scope=user");
            exit;
        }
        $this->postTypes = $this->pdo->query("SELECT * FROM post_types_tbl WHERE is_active = 1 ORDER BY type_name ASC")->fetchAll() ?: [];
    }

    public function getCurrentUser(): array { return $this->currentUser; }
    public function getPostTypes(): array { return $this->postTypes; }
}

$page = new UserPageController($pdo);
$currentUser = $page->getCurrentUser();
$postTypes = $page->getPostTypes();
$boundaryPolygonJson = SanMiguelBoundary::getPolygonJson();
$paddedMapBoundsJson = SanMiguelBoundary::getPaddedMapBoundsJson();
$boundaryCenterJson  = json_encode(SanMiguelBoundary::getCenter(), JSON_THROW_ON_ERROR);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title>PWDB Portal | Citizen Community Hub</title>
    <!-- Leaflet & MarkerCluster CSS -->
    <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" integrity="sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY=" crossorigin=""/>
    <link rel="stylesheet" href="https://unpkg.com/leaflet.markercluster@1.5.3/dist/MarkerCluster.css"/>
    <link rel="stylesheet" href="https://unpkg.com/leaflet.markercluster@1.5.3/dist/MarkerCluster.Default.css"/>
    <style>
        :root {
            --surface-bg: #f8fafc;
            --surface-card: #ffffff;
            --sidebar-bg: #0f172a;
            --sidebar-hover: #1e293b;
            --sidebar-active: #2563eb;
            --text-primary: #0f172a;
            --text-secondary: #475569;
            --text-muted: #94a3b8;
            --border-color: #e2e8f0;
            --primary: #2563eb;
            --primary-hover: #1d4ed8;
            --success: #10b981;
            --success-light: #d1fae5;
            --warning: #f59e0b;
            --warning-light: #fef3c7;
            --danger: #ef4444;
            --danger-light: #fee2e2;
            --sidebar-width: 270px;
            --sidebar-collapsed-width: 72px;
            --header-height: 64px;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: var(--surface-bg); color: var(--text-primary); min-height: 100vh; display: flex; overflow-x: hidden; }

        .sidebar {
            width: var(--sidebar-width);
            background: var(--sidebar-bg);
            color: #f8fafc;
            display: flex;
            flex-direction: column;
            position: fixed;
            top: 0;
            bottom: 0;
            left: 0;
            z-index: 1600;
            transition: width 0.25s ease, transform 0.25s ease;
            box-shadow: 2px 0 16px rgba(0,0,0,0.12);
        }

        .sidebar.collapsed { width: var(--sidebar-collapsed-width); }

        .sidebar-brand {
            height: var(--header-height);
            padding: 0 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid #1e293b;
            flex-shrink: 0;
        }

        .brand-text-wrap { display: flex; align-items: center; gap: 10px; overflow: hidden; white-space: nowrap; }
        .brand-title { font-size: 17px; font-weight: 800; letter-spacing: -0.3px; color: #60a5fa; }
        .badge-portal-tag { background: #2563eb; color: #fff; font-size: 10px; padding: 2px 6px; border-radius: 4px; font-weight: 700; text-transform: uppercase; }
        .sidebar.collapsed .brand-text-wrap { display: none; }

        .sidebar-nav { flex: 1; padding: 16px 10px; overflow-y: auto; display: flex; flex-direction: column; gap: 4px; scrollbar-width: none; }
        .sidebar-nav::-webkit-scrollbar { display: none; }

        .nav-item-btn {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 11px 14px;
            border: none;
            background: transparent;
            color: var(--text-muted);
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.15s ease;
            text-align: left;
            width: 100%;
            white-space: nowrap;
            position: relative;
        }

        .nav-item-btn:hover { background: var(--sidebar-hover); color: #f8fafc; }
        .nav-item-btn.active { background: var(--sidebar-active); color: #ffffff; box-shadow: 0 4px 12px rgba(37,99,235,0.3); }

        .nav-icon { font-size: 17px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; width: 24px; }
        .nav-label { flex: 1; overflow: hidden; text-overflow: ellipsis; }
        .sidebar.collapsed .nav-label { display: none; }

        .badge-nav-counter { background: var(--danger); color: #fff; font-size: 11px; padding: 2px 7px; border-radius: 12px; font-weight: 700; margin-left: auto; }
        .badge-nav-counter.clean { background: var(--success); }
        .sidebar.collapsed .badge-nav-counter { position: absolute; top: 6px; right: 8px; padding: 1px 5px; font-size: 9px; margin: 0; }

        .sidebar-footer { padding: 14px; border-top: 1px solid #1e293b; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
        .user-info { display: flex; flex-direction: column; overflow: hidden; white-space: nowrap; }
        .user-name { font-size: 13px; font-weight: 700; color: #f8fafc; text-overflow: ellipsis; overflow: hidden; }
        .user-sub { font-size: 11px; color: var(--text-muted); }
        .sidebar.collapsed .user-info { display: none; }

        .sidebar-collapse-btn { background: #1e293b; border: 1px solid #334155; color: #94a3b8; border-radius: 6px; width: 32px; height: 32px; display: flex; align-items: center; justify-content: center; cursor: pointer; transition: 0.15s; flex-shrink: 0; }
        .sidebar-collapse-btn:hover { color: #ffffff; background: #334155; }

        .app-workspace { margin-left: var(--sidebar-width); flex: 1; display: flex; flex-direction: column; min-width: 0; transition: margin-left 0.25s ease; }
        .sidebar.collapsed ~ .app-workspace { margin-left: var(--sidebar-collapsed-width); }

        .top-app-header { height: var(--header-height); background: var(--surface-card); border-bottom: 1px solid var(--border-color); padding: 0 24px; display: flex; align-items: center; justify-content: space-between; position: sticky; top: 0; z-index: 1400; }
        .header-title-wrap { display: flex; align-items: center; gap: 14px; }
        .mobile-menu-trigger { display: none; background: none; border: 1px solid var(--border-color); border-radius: 6px; width: 36px; height: 36px; font-size: 18px; cursor: pointer; align-items: center; justify-content: center; color: var(--text-primary); }
        .header-page-title { font-size: 16px; font-weight: 700; color: var(--text-primary); }
        .header-actions-wrap { display: flex; align-items: center; gap: 12px; }
        .standing-pill-badge { display: inline-flex; align-items: center; gap: 6px; padding: 5px 11px; border-radius: 20px; font-size: 12px; font-weight: 700; text-transform: uppercase; }
        .logout-btn { padding: 7px 14px; background: var(--danger-light); color: var(--danger); border: 1px solid #fecaca; text-decoration: none; border-radius: 6px; font-size: 12px; font-weight: 700; transition: 0.15s; }
        .logout-btn:hover { background: var(--danger); color: #fff; }

        .main-content { padding: 24px; max-width: 1400px; width: 100%; margin: 0 auto; }
        .view-section { display: none; }
        .view-section.active { display: block; }

        @media (max-width: 1024px) {
            .sidebar { transform: translateX(-100%); width: var(--sidebar-width) !important; }
            .sidebar.mobile-open { transform: translateX(0); }
            .app-workspace { margin-left: 0 !important; }
            .mobile-menu-trigger { display: inline-flex; }
            .sidebar-collapse-btn { display: none; }
            .sidebar-overlay { display: none; position: fixed; inset: 0; background: rgba(15,23,42,0.6); z-index: 1550; }
            .sidebar-overlay.active { display: block; }
        }

        .map-card { background: var(--surface-card); border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); overflow: hidden; border: 1px solid var(--border-color); margin-bottom: 24px; position: relative; z-index: 1; }
        .map-header { padding: 14px 20px; font-size: 14px; font-weight: 700; background: #ffffff; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
        #dashboardMap { height: 400px; width: 100%; position: relative; z-index: 1; }
        #pickerMap, #editPickerMap { height: 180px; width: 100%; border-radius: 8px; border: 1px solid var(--border-color); margin: 6px 0 8px 0; }

        .boundary-status-hint { display: block; margin-top: 6px; font-size: 11px; font-weight: 600; color: var(--text-secondary); }
        .boundary-status-hint.valid { color: #065f46; }
        .boundary-status-hint.invalid { color: #b91c1c; }

        .map-organizer-wrapper { background: #fcfcfc; border-top: 1px solid var(--border-color); }
        .map-organizer-header { padding: 12px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
        .map-organizer-title { font-size: 13px; font-weight: 700; color: #334155; display: flex; align-items: center; gap: 8px; }
        .feed-tabs-bar { display: flex; flex-direction: column; gap: 10px; padding: 14px 20px; background: #fcfcfc; }
        .organizer-row { display: flex; align-items: center; flex-wrap: wrap; gap: 7px; }
        .organizer-label { font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); min-width: 90px; letter-spacing: 0.4px; }
        .feed-tab-btn { padding: 5px 12px; border: 1px solid var(--border-color); border-radius: 20px; background: #fff; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; transition: 0.15s; }
        .feed-tab-btn:hover { background: #f8fafc; border-color: var(--primary); color: var(--primary); }
        .feed-tab-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
        .feed-tab-btn.tab-completed.active { background: var(--success); border-color: var(--success); }
        .feed-tab-count { background: rgba(0,0,0,0.06); padding: 1px 6px; border-radius: 10px; font-size: 11px; font-weight: 700; }
        .feed-tab-btn.active .feed-tab-count { background: rgba(255,255,255,0.25); color: #fff; }
        .type-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex-shrink: 0; }

        .feed-container { display: flex; flex-direction: column; gap: 16px; }
        .post-card { background: var(--surface-card); border-radius: 12px; border: 1px solid var(--border-color); box-shadow: 0 1px 3px rgba(0,0,0,0.02); padding: 20px; position: relative; }
        .post-card.highlighted { border-color: var(--primary); box-shadow: 0 0 14px rgba(37,99,235,0.4); }
        .post-header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 10px; gap: 10px; flex-wrap: wrap; }
        .post-title { font-size: 16px; font-weight: 700; color: var(--text-primary); }
        .post-meta { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; font-size: 12px; align-items: center; }
        .badge { padding: 3px 8px; border-radius: 6px; font-weight: 700; text-transform: uppercase; font-size: 10px; display: inline-flex; align-items: center; gap: 4px; }
        .badge-type { color: #fff; }
        .badge-manager { background: #6366f1; color: #fff; }
        .badge-status-unaddressed { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
        .badge-status-acknowledged { background: #ede9fe; color: #6d28d9; border: 1px solid #ddd6fe; }
        .badge-status-ongoing { background: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; }
        .badge-status-halted { background: var(--warning-light); color: #b45309; border: 1px solid #fde68a; }
        .badge-status-resolved { background: var(--success-light); color: #065f46; border: 1px solid #a7f3d0; }
        .badge-status-dismissed, .badge-status-rejected { background: var(--danger-light); color: #991b1b; border: 1px solid #fecaca; }
        .badge-verified { background: var(--success-light); color: #065f46; border: 1px solid #a7f3d0; }
        .badge-unverified { background: var(--warning-light); color: #b45309; border: 1px solid #fde68a; }
        .badge-dismissed { background: var(--danger-light); color: #991b1b; border: 1px solid #fecaca; }

        .post-description { font-size: 14px; line-height: 1.55; color: #334155; margin-bottom: 14px; }
        .post-explanation { background: #f8fafc; padding: 12px; border-left: 3px solid var(--primary); font-size: 13px; color: #334155; margin-bottom: 12px; border-radius: 0 6px 6px 0; }
        .post-explanation.rejected-note { background: #fff5f5; border-left-color: var(--danger); color: #991b1b; }
        .gdrive-btn { display: inline-flex; align-items: center; gap: 6px; padding: 7px 12px; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 12px; font-weight: 600; color: var(--primary); text-decoration: none; }
        .post-actions { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; border-top: 1px solid var(--border-color); padding-top: 14px; gap: 10px; }
        .btn-action { display: inline-flex; align-items: center; gap: 5px; padding: 6px 12px; border-radius: 6px; border: 1px solid var(--border-color); background: #fff; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text-secondary); transition: 0.15s; }
        .btn-action:hover { background: #f8fafc; }
        .btn-action.active-up { background: var(--success-light); border-color: var(--success); color: #065f46; }
        .btn-action.active-down { background: var(--danger-light); border-color: var(--danger); color: #991b1b; }
        .btn-action.btn-edit { border-color: var(--primary); color: var(--primary); background: #eff6ff; font-weight: 700; }
        .btn-report { color: var(--danger); border-color: #fecaca; }
        .btn-report:hover { background: var(--danger-light); }

        .report-dropdown-wrap { position: relative; display: inline-flex; }
        .report-dropdown-menu { display: none; position: absolute; top: calc(100% + 6px); right: 0; min-width: 210px; background: #fff; border: 1px solid var(--border-color); border-radius: 8px; box-shadow: 0 8px 20px rgba(0,0,0,0.12); padding: 6px; z-index: 120; flex-direction: column; gap: 4px; }
        .report-dropdown-menu.open { display: flex; }
        .report-dropdown-item { width: 100%; display: flex; align-items: center; gap: 8px; padding: 8px 10px; border: none; background: transparent; border-radius: 6px; font-size: 13px; font-weight: 600; color: var(--danger); cursor: pointer; text-align: left; }
        .report-dropdown-item:hover { background: var(--danger-light); }

        .fab-btn { position: fixed; bottom: 28px; right: 28px; background: var(--primary); color: #fff; border: none; border-radius: 50px; padding: 14px 22px; font-size: 14px; font-weight: 700; box-shadow: 0 6px 20px rgba(37,99,235,0.35); cursor: pointer; display: flex; align-items: center; gap: 8px; z-index: 1200; }
        .data-card { background: var(--surface-card); border-radius: 12px; border: 1px solid var(--border-color); overflow: hidden; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
        .data-card-header { padding: 16px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); font-size: 15px; font-weight: 700; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }

        .warnings-status-box { background: #fdfdfd; border: 1px solid var(--border-color); border-radius: 8px; padding: 14px; margin-bottom: 20px; }
        .warnings-status-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; font-size: 12px; font-weight: 700; }
        .warning-pills-bar { display: flex; gap: 4px; height: 8px; border-radius: 4px; overflow: hidden; background: #e2e8f0; margin-bottom: 8px; }
        .warning-pill-segment { flex: 1; background: #cbd5e1; }
        .warning-pill-segment.active-warning { background: var(--danger); }

        .modal-overlay { display: none; position: fixed; inset: 0; background: rgba(15,23,42,0.65); z-index: 2000; align-items: flex-start; justify-content: center; overflow-y: auto; padding: max(16px, env(safe-area-inset-top, 16px)) 16px 24px 16px; }
        .modal-overlay.active { display: flex; }
        .modal-box { background: #fff; width: 100%; max-width: 540px; border-radius: 12px; margin: auto 0; max-height: calc(100vh - 48px); display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 20px 40px rgba(0,0,0,0.25); }
        .modal-box > form { display: flex; flex-direction: column; flex: 1; min-height: 0; }
        .modal-header { padding: 14px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; flex-shrink: 0; }
        .modal-title { font-size: 15px; font-weight: 700; color: var(--text-primary); }
        .modal-close { background: none; border: none; font-size: 22px; color: var(--text-muted); cursor: pointer; line-height: 1; }
        .modal-body { padding: 18px 20px; overflow-y: auto; flex: 1; min-height: 0; }
        .modal-footer { padding: 12px 20px; background: #f8fafc; border-top: 1px solid var(--border-color); display: flex; justify-content: flex-end; gap: 8px; flex-shrink: 0; }
        .form-group { margin-bottom: 12px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #334155; margin-bottom: 5px; }
        input, textarea, select { width: 100%; padding: 8px 11px; border: 1px solid var(--border-color); border-radius: 6px; font-size: 13px; color: var(--text-primary); }
        input:focus, textarea:focus, select:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px rgba(37,99,235,0.1); }
        .btn-primary { padding: 8px 16px; background: var(--primary); color: #fff; border: none; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; }
        .btn-primary:hover { background: var(--primary-hover); }
        .btn-secondary { padding: 8px 16px; background: #f1f5f9; color: var(--text-secondary); border: 1px solid var(--border-color); border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; }

        .alert { display: none; padding: 11px 14px; border-radius: 6px; margin-bottom: 14px; font-size: 13px; }
        .alert.error { background: var(--danger-light); color: #991b1b; border: 1px solid #fecaca; }
        .alert.success { background: var(--success-light); color: #065f46; border: 1px solid #a7f3d0; }
        .alert.warning { background: var(--warning-light); color: #b45309; border: 1px solid #fde68a; }

        .ratio-bar-wrapper { margin-bottom: 15px; background: #f8fafc; padding: 12px; border-radius: 8px; border: 1px solid var(--border-color); }
        .ratio-bar-labels { display: flex; justify-content: space-between; font-size: 12px; font-weight: 700; margin-bottom: 6px; }
        .ratio-bar-container { display: flex; height: 10px; border-radius: 5px; overflow: hidden; background: #cbd5e1; }
        .ratio-bar-for { background: var(--success); transition: width 0.3s; }
        .ratio-bar-against { background: var(--danger); transition: width 0.3s; }
        .testimony-tabs { display: flex; gap: 6px; border-bottom: 2px solid var(--border-color); margin-bottom: 12px; }
        .testimony-tab-btn { border: none; background: none; padding: 6px 12px; font-weight: 600; font-size: 12px; color: var(--text-secondary); cursor: pointer; border-bottom: 3px solid transparent; margin-bottom: -2px; }
        .testimony-tab-btn.active { color: var(--primary); border-bottom-color: var(--primary); }
        .testimony-list-container { max-height: 200px; overflow-y: auto; margin-bottom: 14px; display: flex; flex-direction: column; gap: 8px; }
        .testimony-card { padding: 11px; border-radius: 6px; background: #f8fafc; border: 1px solid var(--border-color); font-size: 12px; }
        .btn-testimony-report { background: none; border: none; color: #dc2626; font-size: 11px; font-weight: 600; cursor: pointer; padding: 2px 6px; border-radius: 4px; }
        .btn-testimony-report:hover { background: var(--danger-light); }

        .media-preview-box { margin-bottom: 14px; display: flex; flex-direction: column; gap: 8px; }
        .media-preview-img { max-width: 100%; max-height: 280px; width: auto; border-radius: 8px; border: 1px solid var(--border-color); object-fit: contain; }
        .media-preview-video { max-width: 100%; max-height: 280px; border-radius: 8px; border: 1px solid var(--border-color); background: #000; }
        .media-toggle-group { display: flex; gap: 8px; margin-bottom: 8px; }
        .media-toggle-btn { flex: 1; padding: 7px 10px; border: 1px solid var(--border-color); border-radius: 6px; background: #f8fafc; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; text-align: center; }
        .media-toggle-btn.active { background: #eff6ff; border-color: var(--primary); color: var(--primary); font-weight: 700; }
        .media-hint { display: block; margin-top: 4px; font-size: 11px; color: var(--text-secondary); line-height: 1.35; }
        .media-hint.error-hint { color: var(--danger); font-weight: 600; }
        .coords-row { display: flex; gap: 8px; }
        .btn-gps { padding: 0 12px; font-size: 12px; font-weight: 600; background: #eff6ff; color: var(--primary); border: 1px solid #bfdbfe; border-radius: 6px; cursor: pointer; }
        .stock-pin-wrapper { background: none; border: none; }
    </style>
</head>
<body>

    <div class="sidebar-overlay" id="sidebarOverlay" onclick="UserApp.toggleMobileSidebar()"></div>

    <aside class="sidebar" id="appSidebar">
        <div class="sidebar-brand">
            <div class="brand-text-wrap">
                <span class="brand-title">PWDB Portal</span>
                <span class="badge-portal-tag">Citizen</span>
            </div>
            <button type="button" class="sidebar-collapse-btn" id="btnCollapseSidebar" title="Toggle Sidebar" onclick="UserApp.toggleDesktopSidebar()">◀</button>
        </div>

        <nav class="sidebar-nav">
            <button type="button" class="nav-item-btn active" id="tabNavDashboard" onclick="UserApp.switchView('dashboard')">
                <span class="nav-icon">🧭</span>
                <span class="nav-label">Live Map & Hub</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavFeed" onclick="UserApp.switchView('feed')">
                <span class="nav-icon">📰</span>
                <span class="nav-label">Community Feed</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavMyPosts" onclick="UserApp.switchView('myPosts')">
                <span class="nav-icon">📝</span>
                <span class="nav-label">My Submissions</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavMyVotes" onclick="UserApp.switchView('myVotes')">
                <span class="nav-icon">👍</span>
                <span class="nav-label">Liked & Disliked</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavMyTestimonies" onclick="UserApp.switchView('myTestimonies')">
                <span class="nav-icon">💬</span>
                <span class="nav-label">My Testimonies</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavWarnings" onclick="UserApp.switchView('warnings')">
                <span class="nav-icon">⚠️</span>
                <span class="nav-label">Warnings & Appeals</span>
                <span class="badge-nav-counter clean" id="sidebarWarningsCounter">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavMyReports" onclick="UserApp.switchView('myReports')">
                <span class="nav-icon">🚩</span>
                <span class="nav-label">Filed Reports</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavInbox" onclick="UserApp.switchView('inbox')">
                <span class="nav-icon">📬</span>
                <span class="nav-label">Inbox Notifications</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavSecurity" onclick="UserApp.switchView('security')">
                <span class="nav-icon">🔒</span>
                <span class="nav-label">Security & Requests</span>
            </button>
        </nav>

        <div class="sidebar-footer">
            <div class="user-info">
                <span class="user-name"><?= htmlspecialchars($currentUser['fname'] . ' ' . $currentUser['lname']) ?></span>
                <span class="user-sub">@<?= htmlspecialchars($currentUser['username']) ?></span>
            </div>
            <a href="logout.php?scope=user" class="logout-btn" title="Sign Out">Exit</a>
        </div>
    </aside>

    <div class="app-workspace">
        <header class="top-app-header">
            <div class="header-title-wrap">
                <button type="button" class="mobile-menu-trigger" onclick="UserApp.toggleMobileSidebar()">☰</button>
                <h1 class="header-page-title" id="activePageHeaderTitle">Live Map & Community Hub</h1>
            </div>
            <div class="header-actions-wrap">
                <span class="standing-pill-badge badge-verified" id="standingPillTop">Good Standing</span>
                <button type="button" class="btn-primary" onclick="UserApp.openCreatePostModal()">+ Report Issue</button>
            </div>
        </header>

        <main class="main-content">
            <!-- 1. DASHBOARD & MAP -->
            <section id="viewDashboard" class="view-section active">
                <div class="map-card">
                    <div class="map-header">
                        <span>San Miguel Barangay Infrastructure Map</span>
                        <small style="color:var(--text-muted);">Blue dashed perimeter indicates the active Barangay San Miguel boundary.</small>
                    </div>
                    <div id="dashboardMap"></div>

                    <div class="map-organizer-wrapper">
                        <div class="map-organizer-header">
                            <span class="map-organizer-title">🧭 Map & Feed Organizer</span>
                            <button type="button" class="btn-secondary" style="font-size:11px; padding:4px 10px;" onclick="UserApp.resetFeedFilters()">↺ Reset Filters</button>
                        </div>
                        <div class="feed-tabs-bar">
                            <div class="organizer-row" id="orgVerificationRow">
                                <span class="organizer-label">Verification:</span>
                                <button type="button" class="feed-tab-btn active" data-org-verif="all" onclick="UserApp.setOrganizerFilter('verification', 'all')">All <span class="feed-tab-count" id="orgCntVerifAll">0</span></button>
                                <button type="button" class="feed-tab-btn" data-org-verif="verified" onclick="UserApp.setOrganizerFilter('verification', 'verified')">Verified <span class="feed-tab-count" id="orgCntVerified">0</span></button>
                                <button type="button" class="feed-tab-btn" data-org-verif="unverified" onclick="UserApp.setOrganizerFilter('verification', 'unverified')">Unverified <span class="feed-tab-count" id="orgCntUnverified">0</span></button>
                            </div>
                            <div class="organizer-row" id="orgStatusRow">
                                <span class="organizer-label">Status:</span>
                                <button type="button" class="feed-tab-btn active" data-org-status="all" onclick="UserApp.setOrganizerFilter('status', 'all')">All <span class="feed-tab-count" id="orgCntStatusAll">0</span></button>
                                <button type="button" class="feed-tab-btn" data-org-status="unaddressed" onclick="UserApp.setOrganizerFilter('status', 'unaddressed')">Unaddressed <span class="feed-tab-count" id="orgCntUnaddressed">0</span></button>
                                <button type="button" class="feed-tab-btn" data-org-status="acknowledged" onclick="UserApp.setOrganizerFilter('status', 'acknowledged')">Acknowledged <span class="feed-tab-count" id="orgCntAcknowledged">0</span></button>
                                <button type="button" class="feed-tab-btn" data-org-status="on-going" onclick="UserApp.setOrganizerFilter('status', 'on-going')">On-going <span class="feed-tab-count" id="orgCntOngoing">0</span></button>
                                <button type="button" class="feed-tab-btn" data-org-status="halted" onclick="UserApp.setOrganizerFilter('status', 'halted')">Halted <span class="feed-tab-count" id="orgCntHalted">0</span></button>
                                <button type="button" class="feed-tab-btn tab-completed" data-org-status="resolved" onclick="UserApp.setOrganizerFilter('status', 'resolved')">✓ Resolved <span class="feed-tab-count" id="orgCntResolved">0</span></button>
                            </div>
                            <div class="organizer-row" id="orgTypeRow">
                                <span class="organizer-label">Categories:</span>
                                <button type="button" class="feed-tab-btn active" data-org-type="all" onclick="UserApp.setOrganizerFilter('type_id', 'all')">All Types <span class="feed-tab-count" id="orgCntTypeAll">0</span></button>
                                <?php foreach ($postTypes as $pt): ?>
                                    <button type="button" class="feed-tab-btn" data-org-type="<?= htmlspecialchars($pt['type_id']) ?>" onclick="UserApp.setOrganizerFilter('type_id', '<?= htmlspecialchars($pt['type_id']) ?>')">
                                        <span class="type-dot" style="background: <?= htmlspecialchars($pt['pin_color']) ?>;"></span>
                                        <?= htmlspecialchars($pt['type_name']) ?>
                                        <span class="feed-tab-count" id="orgCntType_<?= htmlspecialchars($pt['type_id']) ?>">0</span>
                                    </button>
                                <?php endforeach; ?>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="data-card">
                    <div class="data-card-header">
                        <span>Recent Infrastructure Reports</span>
                        <input type="text" id="dashSearchInput" placeholder="Search report title..." oninput="UserApp.handleSearchInput(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div id="dashboardFeedContainer" class="feed-container" style="padding:20px;"></div>
                    <div id="dashFeedSentinel" style="height:1px;"></div>
                    <div id="dashFeedSpinner" style="text-align:center; padding:18px; color:var(--primary); display:none;">Loading...</div>
                    <div id="dashFeedEndOfFeed" style="text-align:center; padding:14px; color:var(--text-muted); display:none;">End of feed</div>
                </div>
            </section>

            <!-- 2. COMMUNITY FEED -->
            <section id="viewFeed" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Community Activity Feed</span>
                        <input type="text" id="fullFeedSearchInput" placeholder="Search by title..." oninput="UserApp.handleSearchInput(this.value)" style="max-width:240px; padding:6px 12px; border:1px solid var(--border-color); border-radius:6px; font-size:12px;">
                    </div>
                    <div id="fullFeedContainer" class="feed-container" style="padding:20px;"></div>
                    <div id="fullFeedSentinel" style="height:1px;"></div>
                    <div id="fullFeedSpinner" style="text-align:center; padding:18px; color:var(--primary); display:none;">Loading...</div>
                    <div id="fullFeedEndOfFeed" style="text-align:center; padding:14px; color:var(--text-muted); display:none;">End of feed</div>
                </div>
            </section>

            <!-- 3. MY POSTS -->
            <section id="viewMyPosts" class="view-section">
                <div class="data-card">
                    <div class="data-card-header"><span>My Submitted Issues & Reports</span></div>
                    <div id="myPostsList" class="feed-container" style="padding:20px;">Loading your posts...</div>
                </div>
            </section>

            <!-- 4. LIKED & DISLIKED -->
            <section id="viewMyVotes" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Liked & Disliked Posts</span>
                        <select id="filterVoteStance" onchange="UserApp.filterMyVotes()" style="max-width:180px; padding:6px 10px; font-size:12px;">
                            <option value="all">All Voted Posts</option>
                            <option value="1">👍 Upvoted Only</option>
                            <option value="-1">👎 Downvoted Only</option>
                        </select>
                    </div>
                    <div id="myVotesList" class="feed-container" style="padding:20px;">Loading voted posts...</div>
                </div>
            </section>

            <!-- 5. MY TESTIMONIES -->
            <section id="viewMyTestimonies" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>My Community Testimonies</span>
                        <select id="filterMyTestimoniesStance" onchange="UserApp.filterMyTestimonies()" style="max-width:180px; padding:6px 10px; font-size:12px;">
                            <option value="all">All Stances</option>
                            <option value="for">👍 For Only</option>
                            <option value="against">👎 Against Only</option>
                        </select>
                    </div>
                    <div id="myTestimoniesList" class="feed-container" style="padding:20px;">Loading testimonies...</div>
                </div>
            </section>

            <!-- 6. WARNINGS & APPEALS -->
            <section id="viewWarnings" class="view-section">
                <div class="warnings-status-box">
                    <div class="warnings-status-header">
                        <span>Account Safeguard Standing</span>
                        <span id="activeWarningsBadge" class="badge badge-verified">0 / 5 Warnings</span>
                    </div>
                    <div class="warning-pills-bar" id="warningPillsBar">
                        <div class="warning-pill-segment" id="wp1"></div>
                        <div class="warning-pill-segment" id="wp2"></div>
                        <div class="warning-pill-segment" id="wp3"></div>
                        <div class="warning-pill-segment" id="wp4"></div>
                        <div class="warning-pill-segment" id="wp5"></div>
                    </div>
                    <p style="font-size:12px; color:var(--text-secondary); line-height:1.45;" id="warningsNoteText">
                        Your account is in good standing. 5 active warnings are required prior to deactivation. You may appeal any warning below.
                    </p>
                </div>

                <div class="data-card" style="margin-bottom:20px;">
                    <div class="data-card-header"><span>Active & Historical Infractions</span></div>
                    <div id="myWarningsList" class="feed-container" style="padding:20px;">Loading warnings...</div>
                </div>

                <div class="data-card">
                    <div class="data-card-header"><span>My Warning Appeals History</span></div>
                    <div id="myAppealsList" class="feed-container" style="padding:20px;">Loading appeals...</div>
                </div>
            </section>

            <!-- 7. MY REPORTS -->
            <section id="viewMyReports" class="view-section">
                <div class="data-card">
                    <div class="data-card-header"><span>My Lodged Reports</span></div>
                    <div id="myReportsList" class="feed-container" style="padding:20px;">Loading reports...</div>
                </div>
            </section>

            <!-- 8. INBOX -->
            <section id="viewInbox" class="view-section">
                <div class="data-card">
                    <div class="data-card-header"><span>System Inbox Notifications</span></div>
                    <div id="inboxList" class="feed-container" style="padding:20px;">Loading notifications...</div>
                </div>
            </section>

            <!-- 9. SECURITY & SAFEGUARDED DELETIONS -->
            <section id="viewSecurity" class="view-section">
                <div class="data-card" style="margin-bottom:24px;">
                    <div class="data-card-header"><span>Credential Update Request</span></div>
                    <form id="formAccountRequest" onsubmit="UserApp.handleAccountUpdateRequest(event)" style="padding:20px;">
                        <div class="alert" id="updateRequestAlert"></div>
                        <div class="form-group"><label>Requested Username (optional)</label><input type="text" name="requested_username"></div>
                        <div class="form-group"><label>New Password (optional)</label><input type="password" name="new_password"></div>
                        <div class="form-group"><label>Reason for Credential Update *</label><textarea name="update_reason" rows="2" required></textarea></div>
                        <button type="submit" class="btn-primary">Submit Change Request</button>
                    </form>
                </div>

                <div class="data-card" style="margin-bottom:24px;">
                    <div class="data-card-header"><span>Reversible Account Deactivation</span></div>
                    <form id="formDeactivateRequest" onsubmit="UserApp.handleDeactivationRequest(event)" style="padding:20px;">
                        <div class="alert" id="deactivateAlert"></div>
                        <p style="font-size:12px; color:var(--text-secondary); margin-bottom:12px;">
                            Placing your account in deactivated status can be restored with 1-click recovery by a manager.
                        </p>
                        <div class="form-group"><label>Reason for Deactivation *</label><textarea name="deactivation_reason" rows="2" required></textarea></div>
                        <button type="submit" class="btn-secondary" style="color:var(--danger); border-color:#fecaca;">Request Reversible Deactivation</button>
                    </form>
                </div>

                <div class="data-card">
                    <div class="data-card-header"><span>Permanent Account Deletion (Two-Party Safeguarded)</span></div>
                    <div style="padding:20px;">
                        <div id="activeDeletionStatusBox" style="display:none; margin-bottom:15px; padding:14px; background:#fff5f5; border:1px solid #fecaca; border-radius:8px;">
                            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                                <strong>Deletion Ticket #<span id="delReqId">0</span></strong>
                                <span class="badge badge-unverified">AWAITING MANAGER CONFIRMATION</span>
                            </div>
                            <p style="font-size:12px; color:#555; margin-bottom:10px;" id="delReqReasonText"></p>
                            <button type="button" class="btn-secondary" style="font-size:11px;" onclick="UserApp.cancelDeletionRequest()">✕ Cancel Deletion Request</button>
                        </div>

                        <form id="formDeletionRequest" onsubmit="UserApp.handleDeletionRequest(event)">
                            <div class="alert" id="deletionAlert"></div>
                            <p style="font-size:12px; color:var(--text-secondary); margin-bottom:12px;">
                                Account deletion cannot be done one-sidedly. Submitting this request registers a ticket requiring second-party manager authorization.
                            </p>
                            <div class="form-group"><label>Reason for Permanent Deletion *</label><textarea name="reason" rows="2" required placeholder="State why you are requesting permanent removal of your account..."></textarea></div>
                            <button type="submit" class="btn-action btn-report">Initiate Permanent Account Deletion</button>
                        </form>
                    </div>
                </div>
            </section>
        </main>
    </div>

    <button type="button" class="fab-btn" onclick="UserApp.openCreatePostModal()">+ Report Issue</button>

    <!-- CREATE POST MODAL -->
    <div class="modal-overlay" id="createPostModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Report Infrastructure Issue / Hazard</h3>
                <button type="button" class="modal-close" onclick="UserApp.closeModal('createPostModal')">&times;</button>
            </div>
            <form onsubmit="UserApp.handleCreatePost(event)">
                <div class="modal-body">
                    <div class="alert" id="createPostAlert"></div>
                    <div class="form-group"><label>Title *</label><input type="text" name="title" required placeholder="e.g. Broken streetlight on Crossing"></div>
                    <div class="form-group">
                        <label>Issue Category *</label>
                        <select name="type_id" required>
                            <option value="">-- Select Category --</option>
                            <?php foreach ($postTypes as $pt): ?>
                                <option value="<?= htmlspecialchars($pt['type_id']) ?>"><?= htmlspecialchars($pt['type_name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group"><label>Description *</label><textarea name="description" rows="2" required placeholder="Describe severity, hazards, details..."></textarea></div>

                    <div class="form-group">
                        <label>Attached Evidence / Media *</label>
                        <div class="media-toggle-group">
                            <button type="button" class="media-toggle-btn active" id="createMediaBtnUpload" onclick="UserApp.switchMediaOption('create', 'upload', false)">Upload File (&le;15MB)</button>
                            <button type="button" class="media-toggle-btn" id="createMediaBtnGdrive" onclick="UserApp.switchMediaOption('create', 'gdrive', false)">Google Drive Link</button>
                        </div>
                        <input type="hidden" name="media_option" id="createMediaOption" value="upload">
                        <div id="createMediaUploadWrap">
                            <input type="file" name="media_file" id="createMediaFileInput" accept="image/jpeg,image/png,image/gif,image/webp,video/mp4,video/webm,video/quicktime,application/pdf" required onchange="UserApp.handleMediaFileSelect(this, 'create')">
                            <small class="media-hint" id="createMediaHint">Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.</small>
                        </div>
                        <div id="createMediaGdriveWrap" style="display:none;">
                            <input type="url" name="gdrive_link" id="createGdriveInput" placeholder="https://drive.google.com/...">
                            <small class="media-hint">Use a Google Drive link for files larger than 15 MB or folders.</small>
                        </div>
                    </div>

                    <div class="form-group"><label>Stakeholders (optional)</label><input type="text" name="stakeholders" placeholder="e.g. Local Barangay, Water District"></div>
                    <div class="form-group">
                        <label>Pin Location Within Barangay San Miguel Boundary *</label>
                        <div id="pickerMap"></div>
                        <div class="coords-row">
                            <input type="number" step="any" name="latitude" id="inputLat" placeholder="Latitude" required oninput="UserApp.syncInputsToPickerMap()">
                            <input type="number" step="any" name="longitude" id="inputLng" placeholder="Longitude" required oninput="UserApp.syncInputsToPickerMap()">
                            <button type="button" class="btn-gps" onclick="UserApp.fetchGPS()">📍 GPS</button>
                        </div>
                        <small class="boundary-status-hint" id="createBoundaryHint">Tap inside the blue dashed Barangay San Miguel perimeter.</small>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="UserApp.closeModal('createPostModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnSubmitCreatePost">Submit for Review</button>
                </div>
            </form>
        </div>
    </div>

    <!-- EDIT POST MODAL -->
    <div class="modal-overlay" id="editPostModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Edit Your Submission</h3>
                <button type="button" class="modal-close" onclick="UserApp.closeModal('editPostModal')">&times;</button>
            </div>
            <form onsubmit="UserApp.handleEditPostSubmit(event)">
                <input type="hidden" name="post_id" id="editPostId">
                <input type="hidden" name="post_origin_table" id="editPostOrigin">
                <div class="modal-body">
                    <div class="alert" id="editPostAlert"></div>
                    <div class="form-group"><label>Title *</label><input type="text" name="title" id="editTitle" required></div>
                    <div class="form-group">
                        <label>Category *</label>
                        <select name="type_id" id="editTypeId" required>
                            <?php foreach ($postTypes as $pt): ?>
                                <option value="<?= htmlspecialchars($pt['type_id']) ?>"><?= htmlspecialchars($pt['type_name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group"><label>Description *</label><textarea name="description" id="editDescription" rows="2" required></textarea></div>

                    <div class="form-group">
                        <label>Attached Evidence *</label>
                        <div class="media-toggle-group">
                            <button type="button" class="media-toggle-btn active" id="editMediaBtnUpload" onclick="UserApp.switchMediaOption('edit', 'upload', UserApp.editHasExistingUpload)">Upload File (&le;15MB)</button>
                            <button type="button" class="media-toggle-btn" id="editMediaBtnGdrive" onclick="UserApp.switchMediaOption('edit', 'gdrive', UserApp.editHasExistingUpload)">Google Drive Link</button>
                        </div>
                        <input type="hidden" name="media_option" id="editMediaOption" value="upload">
                        <div id="editMediaUploadWrap">
                            <input type="file" name="media_file" id="editMediaFileInput" accept="image/jpeg,image/png,image/gif,image/webp,video/mp4,video/webm,video/quicktime,application/pdf" onchange="UserApp.handleMediaFileSelect(this, 'edit')">
                            <small class="media-hint" id="editMediaHint">Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.</small>
                        </div>
                        <div id="editMediaGdriveWrap" style="display:none;">
                            <input type="url" name="gdrive_link" id="editGdriveInput" placeholder="https://drive.google.com/...">
                            <small class="media-hint">Use a Google Drive link for files larger than 15 MB or folders.</small>
                        </div>
                    </div>

                    <div class="form-group"><label>Stakeholders (optional)</label><input type="text" name="stakeholders" id="editStakeholders"></div>
                    <div class="form-group">
                        <label>Pin Location Within Barangay San Miguel Boundary *</label>
                        <div id="editPickerMap"></div>
                        <div class="coords-row">
                            <input type="number" step="any" name="latitude" id="editInputLat" placeholder="Latitude" required oninput="UserApp.syncEditInputsToPickerMap()">
                            <input type="number" step="any" name="longitude" id="editInputLng" placeholder="Longitude" required oninput="UserApp.syncEditInputsToPickerMap()">
                            <button type="button" class="btn-gps" onclick="UserApp.fetchEditGPS()">📍 GPS</button>
                        </div>
                        <small class="boundary-status-hint" id="editBoundaryHint">Coordinates must stay inside the Barangay San Miguel perimeter.</small>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="UserApp.closeModal('editPostModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnSubmitEditPost">Save Changes</button>
                </div>
            </form>
        </div>
    </div>

    <!-- TESTIFY MODAL -->
    <div class="modal-overlay" id="testifyModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Community Testimonies</h3>
                <button type="button" class="modal-close" onclick="UserApp.closeModal('testifyModal')">&times;</button>
            </div>
            <div class="modal-body">
                <div class="ratio-bar-wrapper">
                    <div class="ratio-bar-labels">
                        <span style="color:var(--success);" id="labelForRatio">For: 0 (0%)</span>
                        <span style="color:var(--danger);" id="labelAgainstRatio">Against: 0 (0%)</span>
                    </div>
                    <div class="ratio-bar-container">
                        <div class="ratio-bar-for" id="barForRatio" style="width:50%;"></div>
                        <div class="ratio-bar-against" id="barAgainstRatio" style="width:50%;"></div>
                    </div>
                </div>

                <div class="testimony-tabs">
                    <button type="button" class="testimony-tab-btn active" id="tabTestimoniesFor" onclick="UserApp.switchTestimonyTab('for')">👍 For (<span id="countTabFor">0</span>)</button>
                    <button type="button" class="testimony-tab-btn" id="tabTestimoniesAgainst" onclick="UserApp.switchTestimonyTab('against')">👎 Against (<span id="countTabAgainst">0</span>)</button>
                </div>

                <div class="testimony-list-container" id="testimoniesFeedList">Loading testimonies...</div>

                <form onsubmit="UserApp.handleTestifySubmit(event)">
                    <input type="hidden" name="post_id" id="testifyPostId">
                    <input type="hidden" name="post_origin_table" id="testifyPostOrigin">
                    <div class="form-group">
                        <label>Your Stance *</label>
                        <select name="stance" required>
                            <option value="for">For (Affirm/Corroborate report)</option>
                            <option value="against">Against (Refute/Dispute report)</option>
                        </select>
                    </div>
                    <div class="form-group"><label>Statement *</label><textarea name="statement" rows="2" required placeholder="State observations..."></textarea></div>
                    <button type="submit" class="btn-primary" style="width:100%;">Submit Testimony</button>
                </form>
            </div>
            <div class="modal-footer"><button type="button" class="btn-secondary" onclick="UserApp.closeModal('testifyModal')">Close</button></div>
        </div>
    </div>

    <!-- REPORT MODAL -->
    <div class="modal-overlay" id="reportModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title" id="reportModalTitle">Report Content</h3>
                <button type="button" class="modal-close" onclick="UserApp.closeModal('reportModal')">&times;</button>
            </div>
            <form onsubmit="UserApp.handleReportSubmit(event)">
                <input type="hidden" id="reportType" value="post">
                <input type="hidden" id="reportTargetId">
                <input type="hidden" id="reportPostOrigin">
                <div class="modal-body">
                    <div class="form-group">
                        <label id="reportReasonLabel">Violation Reason *</label>
                        <textarea name="reason" rows="3" required placeholder="Explain violation for reviewing managers..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="UserApp.closeModal('reportModal')">Cancel</button>
                    <button type="submit" class="btn-action btn-report">Submit Report</button>
                </div>
            </form>
        </div>
    </div>

    <!-- CITIZEN WARNING APPEAL MODAL -->
    <div class="modal-overlay" id="appealWarningModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Appeal Warning #<span id="appealModalWarnId"></span></h3>
                <button type="button" class="modal-close" onclick="UserApp.closeModal('appealWarningModal')">&times;</button>
            </div>
            <form onsubmit="UserApp.handleWarningAppealSubmit(event)">
                <input type="hidden" name="warning_id" id="appealWarningIdInput">
                <div class="modal-body">
                    <div class="alert" id="appealWarningAlert"></div>
                    <div class="post-explanation rejected-note" style="margin-bottom:12px;">
                        <strong>Infraction Cause:</strong> <span id="appealOriginalReasonText"></span>
                    </div>
                    <div class="form-group">
                        <label>Your Statement & Clarification *</label>
                        <textarea name="appeal_reason" rows="3" required placeholder="Explain why this warning should be nullified..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="UserApp.closeModal('appealWarningModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnSubmitAppeal">Submit Appeal</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Leaflet & MarkerCluster JS -->
    <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js" integrity="sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo=" crossorigin=""></script>
    <script src="https://unpkg.com/leaflet.markercluster@1.5.3/dist/leaflet.markercluster.js"></script>

    <script>
    class UserPortal {
        constructor() {
            this.dashboardMap = null;
            this.clusterGroup = null;
            this.mapMarkers = {};
            this.pickerMap = null;
            this.pickerMarker = null;
            this.lastValidPickerCoords = null;
            this.editPickerMap = null;
            this.editPickerMarker = null;
            this.lastValidEditCoords = null;

            this.boundaryPolygon = <?= $boundaryPolygonJson ?>;
            this.mapBounds       = <?= $paddedMapBoundsJson ?>;
            this.coords          = <?= $boundaryCenterJson ?>;

            this.postsData = [];
            this.seenPostKeys = new Set();
            this.lastCursor = null;
            this.hasMore = true;
            this.isLoading = false;
            this.activeSearchQuery = '';

            this.organizerFilters = {
                verification: 'all',
                status:       'all',
                timeframe:    'all',
                type_id:      'all'
            };

            this.cachedVotedPosts = [];
            this.cachedMyTestimonies = [];
            this.currentTestimonies = [];
            this.activeTestimonyStance = 'for';
            this.heartbeatTimer = null;
            this.hasPendingActivity = false;
            this.isRedirecting = false;
            this.votingLocks = new Set();

            this.maxUploadBytes = 15 * 1024 * 1024;
            this.editHasExistingUpload = false;
            this.editExistingFileLabel = '';

            this.currentUserId = <?= (int)$currentUser['user_id'] ?>;
            this.api = 'user_handler.php';

            this.pageTitles = {
                'dashboard': 'Live Map & Infrastructure Hub',
                'feed': 'Community Public Feed',
                'myPosts': 'My Submitted Reports',
                'myVotes': 'Liked & Disliked Posts',
                'myTestimonies': 'My Community Testimonies',
                'warnings': 'Official Warnings & Safeguard Appeals',
                'myReports': 'My Lodged Content Reports',
                'inbox': 'System Inbox Notifications',
                'security': 'Account Security & Safeguarded Deletion'
            };
        }

        init() {
            this.initDashboardMap();
            this.loadFeedCounts();
            this.loadMapPins();
            this.initInfiniteScroll();
            this.loadNextFeedChunk();
            this.loadWarningsSummary();
            this.initActivityTracking();
            this.initHeartbeat();
            this.bindReportMenuAutoClose();
            this.bindTelemetry();
        }

        bindReportMenuAutoClose() {
            document.addEventListener('click', (e) => {
                if (!e.target.closest('.report-dropdown-wrap')) {
                    document.querySelectorAll('.report-dropdown-menu.open').forEach(el => el.classList.remove('open'));
                }
            });
        }

        // ==========================================
        // GEOSPATIAL BOUNDARY VALIDATION & OVERLAY
        // ==========================================
        addBoundaryOverlay(targetMap) {
            if (!targetMap || !Array.isArray(this.boundaryPolygon)) return null;
            return L.polygon(this.boundaryPolygon, {
                color: '#2563eb',
                weight: 2.5,
                dashArray: '6, 4',
                fillColor: '#3b82f6',
                fillOpacity: 0.08,
                interactive: false
            }).addTo(targetMap);
        }

        isPointOnSegment(pLat, pLng, aLat, aLng, bLat, bLng, epsilon = 1e-9) {
            const cross = (pLat - aLat) * (bLng - aLng) - (pLng - aLng) * (bLat - aLat);
            if (Math.abs(cross) > epsilon) return false;
            const minLat = Math.min(aLat, bLat) - epsilon;
            const maxLat = Math.max(aLat, bLat) + epsilon;
            const minLng = Math.min(aLng, bLng) - epsilon;
            const maxLng = Math.max(aLng, bLng) + epsilon;
            return pLat >= minLat && pLat <= maxLat && pLng >= minLng && pLng <= maxLng;
        }

        isInsideBoundary(lat, lng) {
            const nLat = parseFloat(lat);
            const nLng = parseFloat(lng);
            if (!Number.isFinite(nLat) || !Number.isFinite(nLng)) return false;

            const poly = this.boundaryPolygon;
            const count = poly.length;
            if (count < 3) return false;

            let inside = false;
            for (let i = 0, j = count - 1; i < count; j = i++) {
                const latI = poly[i][0], lngI = poly[i][1];
                const latJ = poly[j][0], lngJ = poly[j][1];

                if (this.isPointOnSegment(nLat, nLng, latI, lngI, latJ, lngJ)) {
                    return true;
                }

                const intersects = ((latI > nLat) !== (latJ > nLat))
                    && (nLng < (lngJ - lngI) * (nLat - latI) / (latJ - latI) + lngI);
                if (intersects) inside = !inside;
            }
            return inside;
        }

        updateBoundaryHint(hintId, isValid, message) {
            const el = document.getElementById(hintId);
            if (!el) return;
            el.className = `boundary-status-hint ${isValid === null ? '' : (isValid ? 'valid' : 'invalid')}`;
            el.textContent = message;
        }

        toggleDesktopSidebar() {
            const sidebar = document.getElementById('appSidebar');
            const btn = document.getElementById('btnCollapseSidebar');
            const isCollapsed = sidebar.classList.toggle('collapsed');
            btn.textContent = isCollapsed ? '▶' : '◀';
            if (this.dashboardMap) {
                setTimeout(() => this.dashboardMap.invalidateSize(), 260);
            }
        }

        toggleMobileSidebar() {
            const sidebar = document.getElementById('appSidebar');
            const overlay = document.getElementById('sidebarOverlay');
            const isOpen = sidebar.classList.toggle('mobile-open');
            overlay.classList.toggle('active', isOpen);
        }

        initActivityTracking() {
            ['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll', 'click'].forEach(evt => {
                document.addEventListener(evt, () => { this.hasPendingActivity = true; }, { passive: true });
            });
        }

        initHeartbeat() {
            this.heartbeatTimer = setInterval(async () => {
                if (this.isRedirecting) return;
                const act = this.hasPendingActivity;
                this.hasPendingActivity = false;
                try {
                    const res = await fetch(`${this.api}?action=ping_session${act ? '&active=1' : ''}`);
                    if (res.status === 401) {
                        alert('Session expired due to inactivity.');
                        window.location.href = 'index.php?expired=1';
                    }
                } catch {}
            }, 10000);
        }

        async request(action, method = 'GET', body = null) {
            const url = method === 'GET' ? `${this.api}?action=${action}` : this.api;
            const options = { method };
            if (method === 'POST') {
                if (!(body instanceof FormData)) body = new FormData();
                if (!body.has('action')) body.append('action', action);
                options.body = body;
            }
            const res = await fetch(url, options);
            if (res.status === 401) {
                alert('Session expired.');
                window.location.href = 'index.php';
                return { status: 'error', message: 'Unauthorized' };
            }
            return await res.json();
        }

        switchView(view) {
            document.querySelectorAll('.view-section').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.nav-item-btn').forEach(el => el.classList.remove('active'));

            const cap = view.charAt(0).toUpperCase() + view.slice(1);
            document.getElementById(`tabNav${cap}`)?.classList.add('active');
            document.getElementById(`view${cap}`)?.classList.add('active');
            document.getElementById('activePageHeaderTitle').textContent = this.pageTitles[view] || 'Community Hub';

            const sidebar = document.getElementById('appSidebar');
            if (sidebar.classList.contains('mobile-open')) {
                this.toggleMobileSidebar();
            }

            if (view === 'dashboard' && this.dashboardMap) {
                setTimeout(() => this.dashboardMap.invalidateSize(), 200);
            }
            if (view === 'myPosts') this.loadMyPosts();
            if (view === 'myVotes') this.loadMyVotes();
            if (view === 'myTestimonies') this.loadMyTestimonies();
            if (view === 'warnings') this.loadWarningsSection();
            if (view === 'myReports') this.loadMyReports();
            if (view === 'inbox') this.loadInbox();
            if (view === 'security') this.loadDeletionRequestStatus();
        }

        initDashboardMap() {
            this.dashboardMap = L.map('dashboardMap', {
                maxBounds: this.mapBounds,
                maxBoundsViscosity: 0.85,
                minZoom: 14
            }).setView(this.coords, 15);
            L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19 }).addTo(this.dashboardMap);
            this.addBoundaryOverlay(this.dashboardMap);
            this.clusterGroup = L.markerClusterGroup({ maxClusterRadius: 45, spiderfyOnMaxZoom: true, showCoverageOnHover: false });
            this.dashboardMap.addLayer(this.clusterGroup);
        }

        buildFilterParams(params) {
            if (this.activeSearchQuery) params.set('search', this.activeSearchQuery);
            if (this.organizerFilters.type_id !== 'all') params.set('type_id', this.organizerFilters.type_id);
            if (this.organizerFilters.status !== 'all') params.set('status', this.organizerFilters.status);
            if (this.organizerFilters.verification !== 'all') params.set('verification', this.organizerFilters.verification);
        }

        async loadFeedCounts() {
            const d = await this.request('get_feed_counts');
            if (d.status === 'success' && d.counts) {
                const c = d.counts;
                document.getElementById('orgCntVerifAll').textContent = c.verification?.all || 0;
                document.getElementById('orgCntVerified').textContent = c.verification?.verified || 0;
                document.getElementById('orgCntUnverified').textContent = c.verification?.unverified || 0;
                document.getElementById('orgCntStatusAll').textContent = c.status?.all || 0;
                document.getElementById('orgCntUnaddressed').textContent = c.status?.unaddressed || 0;
                document.getElementById('orgCntAcknowledged').textContent = c.status?.acknowledged || 0;
                document.getElementById('orgCntOngoing').textContent = c.status?.ongoing || 0;
                document.getElementById('orgCntHalted').textContent = c.status?.halted || 0;
                document.getElementById('orgCntResolved').textContent = c.status?.resolved || 0;
                document.getElementById('orgCntTypeAll').textContent = c.all || 0;
                if (Array.isArray(c.types)) {
                    c.types.forEach(t => {
                        const el = document.getElementById(`orgCntType_${t.type_id}`);
                        if (el) el.textContent = t.count;
                    });
                }
            }
        }

        async loadMapPins() {
            const p = new URLSearchParams({ action: 'get_pins' });
            this.buildFilterParams(p);
            const res = await fetch(`${this.api}?${p.toString()}`);
            const d = await res.json();
            if (d.status === 'success' && d.pins) {
                this.clusterGroup.clearLayers();
                this.mapMarkers = {};
                d.pins.forEach(pin => {
                    const lat = parseFloat(pin.latitude), lng = parseFloat(pin.longitude);
                    if (isNaN(lat) || isNaN(lng)) return;
                    const icon = this.createStockColorPin(pin.pin_color || '#2563eb');
                    const marker = L.marker([lat, lng], { icon });
                    marker.bindPopup(`<strong>${this.escape(pin.title)}</strong><br>${this.escape(pin.type_name)} • ${pin.status}`);
                    marker.on('click', () => this.focusPostCard(pin.post_id, pin.origin_table));
                    this.clusterGroup.addLayer(marker);
                    this.mapMarkers[`${pin.origin_table}_${pin.post_id}`] = marker;
                });
            }
        }

        setOrganizerFilter(dim, val) {
            this.organizerFilters[dim] = String(val);
            const rowKey = dim === 'type_id' ? 'Type' : (dim.charAt(0).toUpperCase() + dim.slice(1));
            const attrKey = dim === 'type_id' ? 'type' : (dim === 'verification' ? 'verif' : dim);
            document.querySelectorAll(`#org${rowKey}Row .feed-tab-btn`).forEach(b => {
                b.classList.toggle('active', b.getAttribute(`data-org-${attrKey}`) === String(val));
            });
            this.loadMapPins();
            this.resetAndReloadFeed();
        }

        resetFeedFilters() {
            this.activeSearchQuery = '';
            document.getElementById('dashSearchInput').value = '';
            document.getElementById('fullFeedSearchInput').value = '';
            this.organizerFilters = { verification: 'all', status: 'all', timeframe: 'all', type_id: 'all' };
            document.querySelectorAll('#orgVerificationRow .feed-tab-btn').forEach(b => b.classList.toggle('active', b.getAttribute('data-org-verif') === 'all'));
            document.querySelectorAll('#orgStatusRow .feed-tab-btn').forEach(b => b.classList.toggle('active', b.getAttribute('data-org-status') === 'all'));
            document.querySelectorAll('#orgTypeRow .feed-tab-btn').forEach(b => b.classList.toggle('active', b.getAttribute('data-org-type') === 'all'));
            this.loadMapPins();
            this.resetAndReloadFeed();
        }

        handleSearchInput(val) {
            this.activeSearchQuery = val.trim();
            this.loadMapPins();
            this.resetAndReloadFeed();
        }

        initInfiniteScroll() {
            ['dashFeedSentinel', 'fullFeedSentinel'].forEach(id => {
                const el = document.getElementById(id);
                if (!el) return;
                const obs = new IntersectionObserver((entries) => {
                    if (entries[0].isIntersecting && this.hasMore && !this.isLoading) {
                        this.loadNextFeedChunk();
                    }
                }, { rootMargin: '250px' });
                obs.observe(el);
            });
        }

        async resetAndReloadFeed() {
            this.postsData = [];
            this.seenPostKeys.clear();
            this.lastCursor = null;
            this.hasMore = true;
            document.getElementById('dashboardFeedContainer').innerHTML = '';
            document.getElementById('fullFeedContainer').innerHTML = '';
            document.getElementById('dashFeedEndOfFeed').style.display = 'none';
            document.getElementById('fullFeedEndOfFeed').style.display = 'none';
            await this.loadNextFeedChunk();
        }

        async loadNextFeedChunk() {
            if (this.isLoading || !this.hasMore) return;
            this.isLoading = true;
            document.getElementById('dashFeedSpinner').style.display = 'block';
            document.getElementById('fullFeedSpinner').style.display = 'block';

            const p = new URLSearchParams({ action: 'get_feed' });
            this.buildFilterParams(p);
            if (this.lastCursor) {
                p.set('cursor_created_at', this.lastCursor.created_at);
                p.set('cursor_post_id', this.lastCursor.post_id);
                p.set('cursor_origin', this.lastCursor.origin_table);
            }

            const res = await fetch(`${this.api}?${p.toString()}`);
            const data = await res.json();
            document.getElementById('dashFeedSpinner').style.display = 'none';
            document.getElementById('fullFeedSpinner').style.display = 'none';
            this.isLoading = false;

            if (data.status === 'success') {
                const inc = data.posts || [];
                this.hasMore = !!data.has_more;
                this.lastCursor = data.next_cursor || null;

                const newPosts = [];
                inc.forEach(post => {
                    const k = `${post.origin_table}_${post.post_id}`;
                    if (!this.seenPostKeys.has(k)) {
                        this.seenPostKeys.add(k);
                        this.postsData.push(post);
                        newPosts.push(post);
                    }
                });

                const html = newPosts.map(p => this.createPostCardHTML(p)).join('');
                document.getElementById('dashboardFeedContainer').insertAdjacentHTML('beforeend', html);
                document.getElementById('fullFeedContainer').insertAdjacentHTML('beforeend', html);

                if (!this.hasMore) {
                    document.getElementById('dashFeedEndOfFeed').style.display = 'block';
                    document.getElementById('fullFeedEndOfFeed').style.display = 'block';
                }
            }
        }

        createPostCardHTML(p, context = 'feed') {
            const key = `${p.origin_table}_${p.post_id}`;
            const authorId = parseInt(p.user_id, 10);
            const isManager = p.author_role === 'manager' || authorId === 0;
            const isOwn = !isManager && authorId === this.currentUserId;
            const canEdit = isOwn && p.origin_table !== 'completed' && p.origin_table !== 'dismissed' && p.origin_table !== 'rejected';
            const isInteractive = p.origin_table !== 'pending' && p.origin_table !== 'rejected' && p.origin_table !== 'dismissed';
            const userVote = parseInt(p.user_vote, 10) || 0;

            return `
                <div class="post-card" id="post-card-${key}">
                    <div class="post-header">
                        <div>
                            <span class="badge" style="background:${p.pin_color || '#2563eb'}; color:#fff;">${this.escape(p.type_name)}</span>
                            <h3 class="post-title" style="margin-top:6px;">${this.escape(p.title)}</h3>
                        </div>
                        <span class="badge badge-${p.verification_state}">${p.verification_state}</span>
                    </div>
                    <div class="post-meta">
                        Author: <strong>${isManager ? 'Official Manager Notice' : '@' + this.escape(p.author_username) + (isOwn ? ' (You)' : '')}</strong> •
                        Status: <span class="badge badge-status-${String(p.status).toLowerCase().replace(/[^a-z]/g, '')}">${p.status}</span> •
                        ${p.created_at}
                    </div>
                    <p class="post-description">${this.escape(p.description)}</p>
                    ${p.explanation ? `<div class="post-explanation"><strong>Note:</strong> ${this.escape(p.explanation)}</div>` : ''}
                    ${this.renderPostMediaHTML(p)}
                    ${isInteractive ? `
                        <div class="post-actions">
                            <div style="display:flex; gap:8px;">
                                <button type="button" class="btn-action ${userVote === 1 ? 'active-up' : ''}" onclick="UserApp.handleVote(${p.post_id}, '${p.origin_table}', 1)">▲ <span>${p.upvotes || 0}</span></button>
                                <button type="button" class="btn-action ${userVote === -1 ? 'active-down' : ''}" onclick="UserApp.handleVote(${p.post_id}, '${p.origin_table}', -1)">▼ <span>${p.downvotes || 0}</span></button>
                                <button type="button" class="btn-action" onclick="UserApp.openTestifyModal(${p.post_id}, '${p.origin_table}')">💬 <span>${p.testimonies_count || 0}</span></button>
                            </div>
                            <div style="display:flex; gap:8px;">
                                <button type="button" class="btn-action" onclick="UserApp.panToPost(${p.latitude}, ${p.longitude}, '${key}')">📍 View Map</button>
                                ${canEdit ? `<button type="button" class="btn-action btn-edit" onclick="UserApp.openEditPostModal(${p.post_id}, '${p.origin_table}')">✏️ Edit</button>` : ''}
                                ${!isOwn ? `
                                    <div class="report-dropdown-wrap">
                                        <button type="button" class="btn-action btn-report" onclick="UserApp.toggleReportMenu(event, this)">🚩 Report ▾</button>
                                        <div class="report-dropdown-menu">
                                            <button type="button" class="report-dropdown-item" onclick="UserApp.openReportPostModal(${p.post_id}, '${p.origin_table}')">🚩 Report Post</button>
                                            ${!isManager ? `<button type="button" class="report-dropdown-item" onclick="UserApp.openReportUserModal(${authorId}, '${this.escape(p.author_username)}')">👤 Report Author</button>` : ''}
                                        </div>
                                    </div>
                                ` : ''}
                            </div>
                        </div>
                    ` : (canEdit ? `
                        <div class="post-actions" style="justify-content:flex-end;">
                            <button type="button" class="btn-action btn-edit" onclick="UserApp.openEditPostModal(${p.post_id}, '${p.origin_table}')">✏️ Edit</button>
                        </div>
                    ` : '')}
                </div>
            `;
        }

        panToPost(lat, lng, key) {
            this.switchView('dashboard');
            setTimeout(() => {
                this.dashboardMap.invalidateSize();
                this.dashboardMap.setView([parseFloat(lat), parseFloat(lng)], 16);
                const marker = this.mapMarkers[key];
                if (marker) marker.openPopup();
            }, 200);
        }

        async focusPostCard(postId, originTable) {
            const key = `${originTable}_${postId}`;
            const card = document.getElementById(`post-card-${key}`);
            if (card) {
                card.scrollIntoView({ behavior: 'smooth', block: 'center' });
                card.classList.add('highlighted');
                setTimeout(() => card.classList.remove('highlighted'), 2000);
            }
        }

        async handleVote(id, originTable, vote) {
            const k = `${originTable}_${id}`;
            if (this.votingLocks.has(k)) return;
            this.votingLocks.add(k);
            const fd = new FormData();
            fd.append('post_id', id);
            fd.append('post_origin_table', originTable);
            fd.append('vote_type', vote);
            const d = await this.request('vote', 'POST', fd);
            this.votingLocks.delete(k);

            if (d.status === 'success') {
                const post = this.postsData.find(p => `${p.origin_table}_${p.post_id}` === k);
                if (post) {
                    post.upvotes = d.upvotes;
                    post.downvotes = d.downvotes;
                    post.user_vote = d.user_vote;
                    document.querySelectorAll(`#post-card-${k}`).forEach(c => {
                        c.replaceWith(this.createPostElementFromHTML(this.createPostCardHTML(post)));
                    });
                }
            }
        }

        createPostElementFromHTML(html) {
            const d = document.createElement('div');
            d.innerHTML = html;
            return d.firstElementChild;
        }

        toggleReportMenu(e, btn) {
            e.stopPropagation();
            const m = btn.closest('.report-dropdown-wrap').querySelector('.report-dropdown-menu');
            document.querySelectorAll('.report-dropdown-menu.open').forEach(el => { if (el !== m) el.classList.remove('open'); });
            m.classList.toggle('open');
        }

        async loadWarningsSummary() {
            const d = await this.request('get_my_warnings');
            if (d.status === 'success') {
                const count = d.active_count || 0;
                document.getElementById('activeWarningsBadge').textContent = `${count} / 5 Warnings`;
                document.getElementById('activeWarningsBadge').className = `badge ${count === 0 ? 'badge-verified' : (count >= 4 ? 'badge-dismissed' : 'badge-unverified')}`;
                
                const topPill = document.getElementById('standingPillTop');
                topPill.textContent = count === 0 ? 'Good Standing' : `${count}/5 Warnings`;
                topPill.className = `standing-pill-badge ${count === 0 ? 'badge-verified' : (count >= 4 ? 'badge-dismissed' : 'badge-pending')}`;

                const navCounter = document.getElementById('sidebarWarningsCounter');
                navCounter.textContent = count;
                navCounter.className = `badge-nav-counter ${count === 0 ? 'clean' : ''}`;

                for (let i = 1; i <= 5; i++) {
                    const pill = document.getElementById(`wp${i}`);
                    if (pill) pill.classList.toggle('active-warning', i <= count);
                }
            }
        }

        async loadWarningsSection() {
            await this.loadWarningsSummary();
            const d = await this.request('get_my_warnings');
            const cWarn = document.getElementById('myWarningsList');
            if (d.status === 'success' && d.warnings) {
                cWarn.innerHTML = d.warnings.length ? d.warnings.map(w => `
                    <div class="post-card" style="border-left:4px solid ${w.status === 'active' ? 'var(--danger)' : 'var(--success)'};">
                        <div class="post-header">
                            <div>
                                <span class="badge ${w.status === 'active' ? 'badge-dismissed' : 'badge-verified'}">WARNING #${w.warning_id}</span>
                                <h4 style="margin: 6px 0;">Standing: ${w.status.toUpperCase()}</h4>
                            </div>
                            <span class="badge badge-${w.status}">${w.status}</span>
                        </div>
                        <p class="post-description"><strong>Violation:</strong> ${this.escape(w.reason)}</p>
                        ${w.nullified_reason ? `<div class="post-explanation"><strong>Resolution Note:</strong> ${this.escape(w.nullified_reason)}</div>` : ''}
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-top:10px;">
                            <small style="color:var(--text-muted);">${w.created_at}</small>
                            ${w.status === 'active' && w.appeal_status === 'none' ? `
                                <button type="button" class="btn-primary" onclick="UserApp.openAppealModal(${w.warning_id}, '${this.escape(w.reason)}')">📝 Appeal Warning</button>
                            ` : (w.appeal_status === 'pending' ? `<span class="badge badge-pending">Appeal Under Review</span>` : '')}
                        </div>
                    </div>
                `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No infractions logged on your account.</div>';
            }

            const appRes = await this.request('get_my_appeals');
            const cApp = document.getElementById('myAppealsList');
            if (appRes.status === 'success' && appRes.appeals) {
                cApp.innerHTML = appRes.appeals.length ? appRes.appeals.map(a => `
                    <div class="post-card" style="border-left:4px solid ${a.status === 'approved' ? 'var(--success)' : (a.status === 'rejected' ? 'var(--danger)' : 'var(--warning)')};">
                        <div class="post-header">
                            <h4>Appeal for Warning #${a.warning_id}</h4>
                            <span class="badge badge-${a.status}">${a.status}</span>
                        </div>
                        <p class="post-description"><strong>Your Statement:</strong> "${this.escape(a.appeal_reason)}"</p>
                        ${a.manager_note ? `<div class="post-explanation"><strong>Manager Feedback:</strong> ${this.escape(a.manager_note)}</div>` : ''}
                    </div>
                `).join('') : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No appeals submitted.</div>';
            }
        }

        openAppealModal(id, reason) {
            document.getElementById('appealModalWarnId').textContent = id;
            document.getElementById('appealWarningIdInput').value = id;
            document.getElementById('appealOriginalReasonText').textContent = reason;
            this.openModal('appealWarningModal');
        }

        async handleWarningAppealSubmit(e) {
            e.preventDefault();
            const d = await this.request('submit_warning_appeal', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                alert(d.message);
                this.closeModal('appealWarningModal');
                this.loadWarningsSection();
            } else alert(d.message);
        }

        async loadMyPosts() {
            const d = await this.request('get_my_posts');
            const c = document.getElementById('myPostsList');
            if (d.status === 'success' && d.posts && d.posts.length) {
                d.posts.forEach(p => {
                    const key = `${p.origin_table}_${p.post_id}`;
                    const idx = this.postsData.findIndex(item => `${item.origin_table}_${item.post_id}` === key);
                    if (idx === -1) this.postsData.push(p);
                    else this.postsData[idx] = p;
                });
                c.innerHTML = d.posts.map(p => this.createPostCardHTML(p, 'my_posts')).join('');
            } else {
                c.innerHTML = '<div style="text-align:center; padding:20px; color:var(--text-muted);">You have not submitted any posts.</div>';
            }
        }

        async loadMyVotes() {
            const d = await this.request('get_my_votes');
            this.cachedVotedPosts = d.voted_posts || [];
            this.filterMyVotes();
        }

        filterMyVotes() {
            const f = document.getElementById('filterVoteStance').value;
            const res = this.cachedVotedPosts.filter(p => f === 'all' || parseInt(p.user_vote, 10) === parseInt(f, 10));
            document.getElementById('myVotesList').innerHTML = res.length
                ? res.map(p => this.createPostCardHTML(p)).join('')
                : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No posts found.</div>';
        }

        async loadMyTestimonies() {
            const d = await this.request('get_my_testimonies');
            this.cachedMyTestimonies = d.testimonies || [];
            this.filterMyTestimonies();
        }

        filterMyTestimonies() {
            const f = document.getElementById('filterMyTestimoniesStance').value;
            const res = this.cachedMyTestimonies.filter(t => f === 'all' || t.stance === f);
            document.getElementById('myTestimoniesList').innerHTML = res.length
                ? res.map(t => `
                    <div class="post-card">
                        <div class="post-header">
                            <div><strong>${this.escape(t.post_title)}</strong></div>
                            <span class="badge ${t.stance === 'for' ? 'badge-verified' : 'badge-dismissed'}">${t.stance.toUpperCase()}</span>
                        </div>
                        <p class="post-description">"${this.escape(t.statement)}"</p>
                        <small style="color:var(--text-muted);">${t.created_at}</small>
                    </div>
                `).join('')
                : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No testimonies found.</div>';
        }

        async loadMyReports() {
            const d = await this.request('get_my_reports');
            document.getElementById('myReportsList').innerHTML = (d.status === 'success' && d.reports && d.reports.length)
                ? d.reports.map(r => `
                    <div class="post-card">
                        <div class="post-header">
                            <div><strong>${this.escape(r.target_type)}</strong></div>
                            <span class="badge badge-${r.status}">${r.status}</span>
                        </div>
                        <p class="post-description"><strong>Reason:</strong> ${this.escape(r.reason)}</p>
                        <small style="color:var(--text-muted);">${r.reported_at}</small>
                    </div>
                `).join('')
                : '<div style="text-align:center; padding:20px; color:var(--text-muted);">No reports lodged.</div>';
        }

        async loadInbox() {
            const d = await this.request('get_inbox');
            document.getElementById('inboxList').innerHTML = (d.status === 'success' && d.notifications && d.notifications.length)
                ? d.notifications.map(n => `
                    <div class="post-card">
                        <h4 style="margin-bottom:6px;">${this.escape(n.title)}</h4>
                        <p class="post-description" style="white-space:pre-line;">${this.escape(n.message)}</p>
                        <small style="color:var(--text-muted);">${n.created_at}</small>
                    </div>
                `).join('')
                : '<div style="text-align:center; padding:20px; color:var(--text-muted);">Your inbox is empty.</div>';
        }

        async loadDeletionRequestStatus() {
            const d = await this.request('get_my_deletion_request');
            const box = document.getElementById('activeDeletionStatusBox');
            const form = document.getElementById('formDeletionRequest');
            if (d.status === 'success' && d.deletion_request && d.deletion_request.status === 'pending') {
                document.getElementById('delReqId').textContent = d.deletion_request.deletion_id;
                document.getElementById('delReqReasonText').textContent = `Reason: "${d.deletion_request.reason}" (${d.deletion_request.created_at})`;
                if (box) box.style.display = 'block';
                if (form) form.style.display = 'none';
            } else {
                if (box) box.style.display = 'none';
                if (form) form.style.display = 'block';
            }
        }

        async handleDeletionRequest(e) {
            e.preventDefault();
            if (!confirm('Are you sure you want to request permanent account deletion? This requires second-party manager confirmation.')) return;
            const d = await this.request('request_account_deletion', 'POST', new FormData(e.target));
            alert(d.message);
            if (d.status === 'success') {
                e.target.reset();
                this.loadDeletionRequestStatus();
            }
        }

        async cancelDeletionRequest() {
            if (!confirm('Cancel your pending deletion ticket?')) return;
            const d = await this.request('cancel_account_deletion', 'POST');
            alert(d.message);
            if (d.status === 'success') this.loadDeletionRequestStatus();
        }

        async handleAccountUpdateRequest(e) {
            e.preventDefault();
            const d = await this.request('request_account_update', 'POST', new FormData(e.target));
            alert(d.message);
            if (d.status === 'success') e.target.reset();
        }

        async handleDeactivationRequest(e) {
            e.preventDefault();
            if (!confirm('Request reversible account deactivation?')) return;
            const d = await this.request('request_deactivation', 'POST', new FormData(e.target));
            alert(d.message);
            if (d.status === 'success') e.target.reset();
        }

        formatBytes(bytes) {
            if (!bytes || isNaN(bytes)) return '0 B';
            if (bytes < 1024) return `${bytes} B`;
            if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
            return `${(bytes / 1048576).toFixed(2)} MB`;
        }

        switchMediaOption(prefix, opt, hasExisting = false) {
            const isUp = (opt === 'upload');
            document.getElementById(`${prefix}MediaOption`).value = opt;
            document.getElementById(`${prefix}MediaBtnUpload`).classList.toggle('active', isUp);
            document.getElementById(`${prefix}MediaBtnGdrive`).classList.toggle('active', !isUp);
            document.getElementById(`${prefix}MediaUploadWrap`).style.display = isUp ? 'block' : 'none';
            document.getElementById(`${prefix}MediaGdriveWrap`).style.display = isUp ? 'none' : 'block';

            const fileInput = document.getElementById(`${prefix}MediaFileInput`);
            const gdriveIn  = document.getElementById(`${prefix}GdriveInput`);
            const hint      = document.getElementById(`${prefix}MediaHint`);

            if (fileInput) fileInput.required = isUp && !hasExisting;
            if (gdriveIn)  gdriveIn.required  = !isUp;

            if (hint && isUp) {
                hint.classList.remove('error-hint');
                if (prefix === 'edit' && hasExisting && this.editExistingFileLabel) {
                    hint.textContent = `Current file: ${this.editExistingFileLabel}. Select a new file (<= 15 MB) only if you want to replace it.`;
                } else if (!fileInput?.files?.length) {
                    hint.textContent = 'Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.';
                }
            }
        }

        handleMediaFileSelect(inputEl, prefix) {
            const hint = document.getElementById(`${prefix}MediaHint`);
            const file = inputEl?.files?.[0];
            if (!file) {
                if (hint) {
                    hint.classList.remove('error-hint');
                    hint.textContent = 'Max 15 MB direct to DB. Allowed: JPG, PNG, GIF, WEBP, MP4, WEBM, MOV, PDF.';
                }
                return;
            }

            if (file.size > this.maxUploadBytes) {
                const sizeMb = (file.size / 1048576).toFixed(2);
                inputEl.value = '';
                if (hint) {
                    hint.classList.add('error-hint');
                    hint.textContent = `Selected file is ${sizeMb} MB, which exceeds the 15 MB direct upload limit. Please switch to Google Drive Link.`;
                }
                return;
            }

            if (hint) {
                hint.classList.remove('error-hint');
                hint.textContent = `Selected: ${file.name} (${this.formatBytes(file.size)})`;
            }
        }

        // ==========================================
        // CREATE / EDIT POST BOUNDARY RESTRICTIONS
        // ==========================================
        openCreatePostModal() {
            this.switchMediaOption('create', 'upload', false);
            this.updateBoundaryHint('createBoundaryHint', null, 'Tap inside the blue dashed Barangay San Miguel perimeter.');
            this.openModal('createPostModal');
            if (!this.pickerMap) {
                this.pickerMap = L.map('pickerMap', {
                    maxBounds: this.mapBounds,
                    maxBoundsViscosity: 0.85,
                    minZoom: 13
                }).setView(this.coords, 14);
                L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19 }).addTo(this.pickerMap);
                this.addBoundaryOverlay(this.pickerMap);
                this.pickerMap.on('click', (e) => this.setPickerCoordinates(e.latlng.lat, e.latlng.lng, true));
            }
            setTimeout(() => this.pickerMap.invalidateSize(), 200);
        }

        setPickerCoordinates(lat, lng, alertOnFail = true) {
            if (!this.isInsideBoundary(lat, lng)) {
                this.updateBoundaryHint('createBoundaryHint', false, '⚠️ Coordinates are outside the Barangay San Miguel boundary.');
                if (this.pickerMarker && this.lastValidPickerCoords) {
                    this.pickerMarker.setLatLng(this.lastValidPickerCoords);
                    document.getElementById('inputLat').value = this.lastValidPickerCoords[0].toFixed(6);
                    document.getElementById('inputLng').value = this.lastValidPickerCoords[1].toFixed(6);
                }
                if (alertOnFail) {
                    alert('Selected location is outside the Barangay San Miguel boundary. Please pin within the highlighted area.');
                }
                return false;
            }

            this.lastValidPickerCoords = [lat, lng];
            document.getElementById('inputLat').value = lat.toFixed(6);
            document.getElementById('inputLng').value = lng.toFixed(6);
            this.updateBoundaryHint('createBoundaryHint', true, '✓ Valid location within Barangay San Miguel.');

            if (!this.pickerMarker) {
                this.pickerMarker = L.marker([lat, lng], { icon: this.createStockColorPin('#2563eb'), draggable: true }).addTo(this.pickerMap);
                this.pickerMarker.on('dragend', (e) => {
                    const p = e.target.getLatLng();
                    this.setPickerCoordinates(p.lat, p.lng, true);
                });
            } else {
                this.pickerMarker.setLatLng([lat, lng]);
            }
            return true;
        }

        syncInputsToPickerMap() {
            const lat = parseFloat(document.getElementById('inputLat').value);
            const lng = parseFloat(document.getElementById('inputLng').value);
            if (!isNaN(lat) && !isNaN(lng)) {
                if (this.isInsideBoundary(lat, lng)) {
                    this.setPickerCoordinates(lat, lng, false);
                } else {
                    this.updateBoundaryHint('createBoundaryHint', false, '⚠️ Coordinates are outside the Barangay San Miguel boundary.');
                }
            }
        }

        fetchGPS() {
            if (navigator.geolocation) {
                navigator.geolocation.getCurrentPosition(
                    (p) => {
                        if (this.setPickerCoordinates(p.coords.latitude, p.coords.longitude, false)) {
                            this.pickerMap.setView([p.coords.latitude, p.coords.longitude], 15);
                        } else {
                            alert('Your GPS location is outside the Barangay San Miguel boundary. Please select a location inside the perimeter.');
                        }
                    },
                    () => alert('GPS not available.')
                );
            }
        }

        async handleCreatePost(e) {
            e.preventDefault();
            const lat = parseFloat(document.getElementById('inputLat').value);
            const lng = parseFloat(document.getElementById('inputLng').value);

            if (!this.isInsideBoundary(lat, lng)) {
                this.updateBoundaryHint('createBoundaryHint', false, '⚠️ Coordinates must be inside the Barangay San Miguel boundary.');
                alert('Submission blocked: coordinates must be strictly inside the Barangay San Miguel boundary.');
                return;
            }

            const btn = document.getElementById('btnSubmitCreatePost');
            btn.disabled = true;
            const d = await this.request('create_post', 'POST', new FormData(e.target));
            btn.disabled = false;
            if (d.status === 'success') {
                alert(d.message);
                this.closeModal('createPostModal');
                e.target.reset();
                this.lastValidPickerCoords = null;
                if (this.pickerMarker) {
                    this.pickerMap.removeLayer(this.pickerMarker);
                    this.pickerMarker = null;
                }
                this.switchView('myPosts');
            } else alert(d.message);
        }

        openEditPostModal(id, origin) {
            const post = this.postsData.find(p => `${p.origin_table}_${p.post_id}` === `${origin}_${id}`);
            if (!post) {
                alert('Could not retrieve post details for editing.');
                return;
            }

            document.getElementById('editPostId').value = id;
            document.getElementById('editPostOrigin').value = origin;
            document.getElementById('editTitle').value = post.title || '';
            document.getElementById('editTypeId').value = post.type_id || '';
            document.getElementById('editDescription').value = post.description || '';
            document.getElementById('editGdriveInput').value = post.gdrive_link || '';
            document.getElementById('editMediaFileInput').value = '';
            document.getElementById('editStakeholders').value = post.stakeholders || '';
            document.getElementById('editInputLat').value = post.latitude || '';
            document.getElementById('editInputLng').value = post.longitude || '';

            const hasDbMedia = (parseInt(post.media_id, 10) || 0) > 0;
            this.editHasExistingUpload = hasDbMedia;
            this.editExistingFileLabel = hasDbMedia
                ? `${post.media_name || 'Attached File'}${post.media_size ? ' (' + this.formatBytes(parseInt(post.media_size, 10)) + ')' : ''}`
                : '';

            this.switchMediaOption('edit', hasDbMedia ? 'upload' : 'gdrive', hasDbMedia);
            this.openModal('editPostModal');

            const pLat = parseFloat(post.latitude);
            const pLng = parseFloat(post.longitude);
            this.lastValidEditCoords = this.isInsideBoundary(pLat, pLng) ? [pLat, pLng] : [...this.coords];

            if (!this.editPickerMap) {
                this.editPickerMap = L.map('editPickerMap', {
                    maxBounds: this.mapBounds,
                    maxBoundsViscosity: 0.85,
                    minZoom: 13
                }).setView(this.lastValidEditCoords, 14);
                L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19 }).addTo(this.editPickerMap);
                this.addBoundaryOverlay(this.editPickerMap);
                this.editPickerMap.on('click', (e) => this.setEditPickerCoordinates(e.latlng.lat, e.latlng.lng, true));
            }
            setTimeout(() => {
                this.editPickerMap.invalidateSize();
                this.setEditPickerCoordinates(pLat, pLng, false);
            }, 200);
        }

        setEditPickerCoordinates(lat, lng, alertOnFail = true) {
            if (!this.isInsideBoundary(lat, lng)) {
                this.updateBoundaryHint('editBoundaryHint', false, '⚠️ Coordinates are outside the Barangay San Miguel boundary.');
                if (this.editPickerMarker && this.lastValidEditCoords) {
                    this.editPickerMarker.setLatLng(this.lastValidEditCoords);
                    document.getElementById('editInputLat').value = this.lastValidEditCoords[0].toFixed(6);
                    document.getElementById('editInputLng').value = this.lastValidEditCoords[1].toFixed(6);
                }
                if (alertOnFail) {
                    alert('Selected location is outside the Barangay San Miguel boundary.');
                }
                return false;
            }

            this.lastValidEditCoords = [lat, lng];
            document.getElementById('editInputLat').value = lat.toFixed(6);
            document.getElementById('editInputLng').value = lng.toFixed(6);
            this.updateBoundaryHint('editBoundaryHint', true, '✓ Valid location within Barangay San Miguel.');

            if (!this.editPickerMarker) {
                this.editPickerMarker = L.marker([lat, lng], { icon: this.createStockColorPin('#2563eb'), draggable: true }).addTo(this.editPickerMap);
                this.editPickerMarker.on('dragend', (e) => {
                    const p = e.target.getLatLng();
                    this.setEditPickerCoordinates(p.lat, p.lng, true);
                });
            } else {
                this.editPickerMarker.setLatLng([lat, lng]);
            }
            return true;
        }

        syncEditInputsToPickerMap() {
            const lat = parseFloat(document.getElementById('editInputLat').value);
            const lng = parseFloat(document.getElementById('editInputLng').value);
            if (!isNaN(lat) && !isNaN(lng)) {
                if (this.isInsideBoundary(lat, lng)) {
                    this.setEditPickerCoordinates(lat, lng, false);
                } else {
                    this.updateBoundaryHint('editBoundaryHint', false, '⚠️ Coordinates are outside the Barangay San Miguel boundary.');
                }
            }
        }

        fetchEditGPS() {
            if (navigator.geolocation) {
                navigator.geolocation.getCurrentPosition(
                    (p) => {
                        if (this.setEditPickerCoordinates(p.coords.latitude, p.coords.longitude, false)) {
                            this.editPickerMap.setView([p.coords.latitude, p.coords.longitude], 15);
                        } else {
                            alert('Your GPS location is outside the Barangay San Miguel boundary.');
                        }
                    },
                    () => alert('GPS not available.')
                );
            }
        }

        async handleEditPostSubmit(e) {
            e.preventDefault();
            const lat = parseFloat(document.getElementById('editInputLat').value);
            const lng = parseFloat(document.getElementById('editInputLng').value);

            if (!this.isInsideBoundary(lat, lng)) {
                this.updateBoundaryHint('editBoundaryHint', false, '⚠️ Coordinates must be inside the Barangay San Miguel boundary.');
                alert('Update blocked: coordinates must be strictly inside the Barangay San Miguel boundary.');
                return;
            }

            const btn = document.getElementById('btnSubmitEditPost');
            btn.disabled = true;
            const d = await this.request('edit_post', 'POST', new FormData(e.target));
            btn.disabled = false;
            if (d.status === 'success') {
                alert('Post updated successfully.');
                this.closeModal('editPostModal');
                this.resetAndReloadFeed();
                if (document.getElementById('viewMyPosts').classList.contains('active')) {
                    this.loadMyPosts();
                }
            } else alert(d.message);
        }

        async openTestifyModal(id, origin) {
            document.getElementById('testifyPostId').value = id;
            document.getElementById('testifyPostOrigin').value = origin;
            this.activeTestimonyStance = 'for';
            document.getElementById('tabTestimoniesFor').classList.add('active');
            document.getElementById('tabTestimoniesAgainst').classList.remove('active');
            this.openModal('testifyModal');
            const d = await this.request(`get_testimonies&post_id=${id}&post_origin_table=${encodeURIComponent(origin)}`);
            if (d.status === 'success') {
                this.currentTestimonies = d.testimonies || [];
                const s = d.stats || { total: 0, for: 0, against: 0, for_pct: 0, against_pct: 0 };
                document.getElementById('labelForRatio').textContent = `For: ${s.for} (${s.for_pct}%)`;
                document.getElementById('labelAgainstRatio').textContent = `Against: ${s.against} (${s.against_pct}%)`;
                document.getElementById('countTabFor').textContent = s.for;
                document.getElementById('countTabAgainst').textContent = s.against;
                document.getElementById('barForRatio').style.width = s.total === 0 ? '50%' : `${s.for_pct}%`;
                document.getElementById('barAgainstRatio').style.width = s.total === 0 ? '50%' : `${s.against_pct}%`;
                this.renderTestimoniesTab();
            }
        }

        switchTestimonyTab(st) {
            this.activeTestimonyStance = st;
            document.getElementById('tabTestimoniesFor').classList.toggle('active', st === 'for');
            document.getElementById('tabTestimoniesAgainst').classList.toggle('active', st === 'against');
            this.renderTestimoniesTab();
        }

        renderTestimoniesTab() {
            const f = this.currentTestimonies.filter(t => t.stance === this.activeTestimonyStance);
            document.getElementById('testimoniesFeedList').innerHTML = f.length ? f.map(t => {
                const isOwn = parseInt(t.user_id, 10) === this.currentUserId;
                return `
                    <div class="testimony-card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                            <strong>@${this.escape(t.username)}</strong>
                            <div>
                                <small style="color:var(--text-muted); margin-right:6px;">${t.created_at}</small>
                                ${!isOwn
                                    ? `<button type="button" class="btn-testimony-report" onclick="UserApp.openReportTestimonyModal(${t.testimony_id})">🚩 Report</button>`
                                    : `<span style="font-size:11px; color:var(--text-muted); font-style:italic;">(You)</span>`
                                }
                            </div>
                        </div>
                        <p>${this.escape(t.statement)}</p>
                    </div>
                `;
            }).join('') : '<div style="text-align:center; padding:15px; color:var(--text-muted);">No testimonies in this category.</div>';
        }

        async handleTestifySubmit(e) {
            e.preventDefault();
            const d = await this.request('add_testimony', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                alert(d.message);
                e.target.reset();
                this.closeModal('testifyModal');
                this.resetAndReloadFeed();
            } else alert(d.message);
        }

        openReportPostModal(id, origin) {
            document.getElementById('reportType').value = 'post';
            document.getElementById('reportTargetId').value = id;
            document.getElementById('reportPostOrigin').value = origin;
            document.getElementById('reportModalTitle').textContent = 'Report Post Content';
            document.querySelector('#reportModal textarea[name="reason"]').value = '';
            this.openModal('reportModal');
        }

        openReportTestimonyModal(testimonyId) {
            document.getElementById('reportType').value = 'testimony';
            document.getElementById('reportTargetId').value = testimonyId;
            document.getElementById('reportPostOrigin').value = '';
            document.getElementById('reportModalTitle').textContent = 'Report Testimony';
            document.querySelector('#reportModal textarea[name="reason"]').value = '';
            this.openModal('reportModal');
        }

        openReportUserModal(uid, username) {
            document.getElementById('reportType').value = 'user';
            document.getElementById('reportTargetId').value = uid;
            document.getElementById('reportPostOrigin').value = '';
            document.getElementById('reportModalTitle').textContent = `Report User @${username}`;
            document.querySelector('#reportModal textarea[name="reason"]').value = '';
            this.openModal('reportModal');
        }

        async handleReportSubmit(e) {
            e.preventDefault();
            const type = document.getElementById('reportType').value;
            const targetId = document.getElementById('reportTargetId').value;
            const reason = e.target.querySelector('textarea[name="reason"]').value.trim();

            const fd = new FormData();
            fd.append('reason', reason);

            if (type === 'user') {
                fd.append('reported_user_id', targetId);
                const d = await this.request('report_user', 'POST', fd);
                alert(d.message);
                if (d.status === 'success') {
                    e.target.reset();
                    this.closeModal('reportModal');
                }
            } else if (type === 'testimony') {
                fd.append('testimony_id', targetId);
                const d = await this.request('report_testimony', 'POST', fd);
                alert(d.message);
                if (d.status === 'success') {
                    e.target.reset();
                    this.closeModal('reportModal');
                }
            } else {
                fd.append('post_id', targetId);
                fd.append('post_origin_table', document.getElementById('reportPostOrigin').value);
                const d = await this.request('report_post', 'POST', fd);
                alert(d.message);
                if (d.status === 'success') {
                    e.target.reset();
                    this.closeModal('reportModal');
                }
            }
        }

        createStockColorPin(color = '#2563eb') {
            const pinSvg = `
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 41" width="25" height="41">
                    <path fill="${color}" stroke="#ffffff" stroke-width="1.2" d="M12.5 0C5.596 0 0 5.596 0 12.5c0 9.375 12.5 28.5 12.5 28.5S25 21.875 25 12.5C25 5.596 19.404 0 12.5 0z"/>
                    <circle cx="12.5" cy="12.5" r="4.5" fill="#ffffff" opacity="0.95"/>
                </svg>
            `;
            return L.divIcon({ className: 'stock-pin-wrapper', html: pinSvg, iconSize: [25, 41], iconAnchor: [12.5, 41], popupAnchor: [0, -36] });
        }

        renderPostMediaHTML(p) {
            const mediaId = parseInt(p.media_id, 10) || 0;
            if (mediaId > 0) {
                const url = `media.php?id=${mediaId}`;
                const dlUrl = `media.php?id=${mediaId}&download=1`;
                const mime = String(p.media_mime || '').toLowerCase();
                if (mime.startsWith('image/')) {
                    return `<div class="media-preview-box"><a href="${url}" target="_blank"><img src="${url}" class="media-preview-img" loading="lazy"></a><a href="${dlUrl}" class="gdrive-btn">⬇ Download Image</a></div>`;
                }
                if (mime.startsWith('video/')) {
                    return `<div class="media-preview-box"><video class="media-preview-video" controls src="${url}"></video><a href="${dlUrl}" class="gdrive-btn">⬇ Download Video</a></div>`;
                }
                return `<div class="media-preview-box"><a href="${url}" target="_blank" class="gdrive-btn">📄 View Attached File</a></div>`;
            }
            if (p.gdrive_link) {
                return `<div style="margin-bottom:12px;"><a href="${this.escape(p.gdrive_link)}" target="_blank" class="gdrive-btn">📁 View Google Drive Evidence</a></div>`;
            }
            return '';
        }

        openModal(id) { document.getElementById(id).classList.add('active'); }
        closeModal(id) { document.getElementById(id).classList.remove('active'); }
        escape(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]); }

        bindTelemetry() {
            document.addEventListener('click', (e) => {
                const el = e.target.closest('button, a, input[type="submit"]');
                if (!el) return;
                const fd = new FormData();
                fd.append('action', 'log_click');
                fd.append('element_name', 'USER_UI: ' + (el.innerText.trim() || el.id || el.name || el.tagName));
                navigator.sendBeacon('auth_handler.php', fd);
            });
        }
    }

    const UserApp = new UserPortal();
    document.addEventListener('DOMContentLoaded', () => UserApp.init());
    </script>
</body>
</html>