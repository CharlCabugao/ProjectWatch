<?php
// super_admin_page.php
ini_set('session.gc_maxlifetime', '2592000');
session_name('PWDB_SADMIN_SESSID');
session_start([
    'cookie_lifetime' => 2592000,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax'
]);
require_once 'db.php';

class SuperAdminPageRenderer {
    private PDO $pdo;

    public function __construct(PDO $pdo) {
        $this->pdo = $pdo;
    }

    public function getActiveSuperAdmin(): array {
        $hasSession = isset($_SESSION['role'], $_SESSION['super_admin_id'], $_SESSION['session_token'])
                      && $_SESSION['role'] === 'super_admin';

        if (!$hasSession) {
            $deviceToken = trim((string)($_COOKIE['pwdb_sadmin_token'] ?? ''));
            if ($deviceToken !== '') {
                try {
                    $tokenStmt = $this->pdo->prepare("
                        SELECT s.super_admin_id, s.session_token, a.username, a.fname, a.lname
                        FROM super_admin_sessions_tbl s
                        JOIN super_admin_accounts_tbl a ON s.super_admin_id = a.super_admin_id
                        WHERE s.session_token = ?
                          AND s.is_logged_in = 1
                          AND TIMESTAMPDIFF(SECOND, s.last_active, NOW()) < 2592000
                        LIMIT 1
                    ");
                    $tokenStmt->execute([$deviceToken]);
                    $recovered = $tokenStmt->fetch();

                    if ($recovered) {
                        session_regenerate_id(true);
                        $_SESSION['role']           = 'super_admin';
                        $_SESSION['super_admin_id'] = (int)$recovered['super_admin_id'];
                        $_SESSION['username']       = (string)$recovered['username'];
                        $_SESSION['session_token']  = (string)$recovered['session_token'];
                        $hasSession = true;
                    }
                } catch (Throwable $e) {
                    error_log("Super Admin token recovery failed: " . $e->getMessage());
                }
            }
        }

        if (!$hasSession) {
            $this->expireDeviceCookie();
            $this->terminateSession();
            header("Location: super_admin_login.php");
            exit;
        }

        $saId  = (int)$_SESSION['super_admin_id'];
        $token = (string)$_SESSION['session_token'];

        try {
            $stmt = $this->pdo->prepare("
                SELECT s.session_token, s.is_logged_in, a.fname, a.lname, a.username
                FROM super_admin_sessions_tbl s
                JOIN super_admin_accounts_tbl a ON s.super_admin_id = a.super_admin_id
                WHERE s.super_admin_id = ?
                LIMIT 1
            ");
            $stmt->execute([$saId]);
            $sa = $stmt->fetch();
        } catch (Throwable $e) {
            error_log("Super Admin query failed: " . $e->getMessage());
            $this->terminateSession();
            header("Location: super_admin_login.php");
            exit;
        }

        if (!$sa || (int)$sa['is_logged_in'] !== 1 || !hash_equals((string)$sa['session_token'], $token)) {
            $this->expireDeviceCookie();
            $this->terminateSession();
            header("Location: super_admin_login.php");
            exit;
        }

        $this->pdo->prepare("UPDATE super_admin_sessions_tbl SET last_active = NOW() WHERE super_admin_id = ?")->execute([$saId]);

        return [
            'super_admin_id' => $saId,
            'fname'          => $sa['fname'],
            'lname'          => $sa['lname'],
            'username'       => $sa['username']
        ];
    }

    private function expireDeviceCookie(): void {
        $isSecure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        setcookie('pwdb_sadmin_token', '', [
            'expires'  => time() - 86400,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isSecure,
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }

    private function terminateSession(): void {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_unset();
            session_destroy();
        }
    }

    public function getCategories(): array {
        return $this->pdo->query("SELECT type_id, type_name, pin_color, is_active FROM post_types_tbl ORDER BY type_name ASC")->fetchAll() ?: [];
    }
}

$renderer = new SuperAdminPageRenderer($pdo);
$currentSuperAdmin = $renderer->getActiveSuperAdmin();
$categories = $renderer->getCategories();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title>PWDB Portal | Super Admin Command Center</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf-autotable/3.8.2/jspdf.plugin.autotable.min.js"></script>
    <style>
        :root {
            --surface-bg: #090d16;
            --surface-workspace: #f8fafc;
            --surface-card: #ffffff;
            --sidebar-bg: #0f172a;
            --sidebar-hover: #1e293b;
            --sidebar-active: #b91c1c;
            --text-primary: #0f172a;
            --text-secondary: #475569;
            --text-muted: #94a3b8;
            --border-color: #e2e8f0;
            --primary: #0284c7;
            --primary-hover: #0369a1;
            --danger: #b91c1c;
            --danger-hover: #991b1b;
            --success: #059669;
            --warning: #d97706;
            --sidebar-width: 270px;
            --sidebar-collapsed-width: 72px;
            --header-height: 64px;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background: var(--surface-workspace); color: var(--text-primary); min-height: 100vh; display: flex; overflow-x: hidden; }

        /* Left Collapsible Sidebar */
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
            box-shadow: 2px 0 16px rgba(0,0,0,0.25);
            border-right: 1px solid #1e293b;
        }

        .sidebar.collapsed {
            width: var(--sidebar-collapsed-width);
        }

        .sidebar-brand {
            height: var(--header-height);
            padding: 0 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid #1e293b;
            flex-shrink: 0;
        }

        .brand-text-wrap {
            display: flex;
            align-items: center;
            gap: 10px;
            overflow: hidden;
            white-space: nowrap;
        }

        .brand-title {
            font-size: 17px;
            font-weight: 800;
            letter-spacing: -0.3px;
            color: #f1f5f9;
        }

        .badge-sadmin-tag {
            background: #b91c1c;
            color: #fff;
            font-size: 10px;
            padding: 2px 6px;
            border-radius: 4px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.4px;
        }

        .sidebar.collapsed .brand-text-wrap {
            display: none;
        }

        .sidebar-nav {
            flex: 1;
            padding: 16px 10px;
            overflow-y: auto;
            display: flex;
            flex-direction: column;
            gap: 4px;
            scrollbar-width: none;
        }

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

        .nav-item-btn:hover {
            background: var(--sidebar-hover);
            color: #f8fafc;
        }

        .nav-item-btn.active {
            background: var(--sidebar-active);
            color: #ffffff;
            box-shadow: 0 4px 12px rgba(185,28,28,0.35);
        }

        .nav-icon {
            font-size: 17px;
            flex-shrink: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            width: 24px;
        }

        .nav-label {
            flex: 1;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .sidebar.collapsed .nav-label {
            display: none;
        }

        .counter-badge {
            background: #ef4444;
            color: #fff;
            font-size: 11px;
            padding: 2px 7px;
            border-radius: 12px;
            font-weight: 700;
            margin-left: auto;
        }

        .sidebar.collapsed .counter-badge {
            position: absolute;
            top: 6px;
            right: 8px;
            padding: 1px 5px;
            font-size: 9px;
            margin: 0;
        }

        .sidebar-footer {
            padding: 14px;
            border-top: 1px solid #1e293b;
            flex-shrink: 0;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }

        .manager-info {
            display: flex;
            flex-direction: column;
            overflow: hidden;
            white-space: nowrap;
        }

        .manager-name {
            font-size: 13px;
            font-weight: 700;
            color: #f8fafc;
            text-overflow: ellipsis;
            overflow: hidden;
        }

        .manager-sub {
            font-size: 11px;
            color: var(--text-muted);
        }

        .sidebar.collapsed .manager-info {
            display: none;
        }

        .sidebar-collapse-btn {
            background: #1e293b;
            border: 1px solid #334155;
            color: #94a3b8;
            border-radius: 6px;
            width: 32px;
            height: 32px;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: 0.15s;
            flex-shrink: 0;
        }

        .sidebar-collapse-btn:hover {
            color: #ffffff;
            background: #334155;
        }

        /* Layout Main Workspace */
        .app-workspace {
            margin-left: var(--sidebar-width);
            flex: 1;
            display: flex;
            flex-direction: column;
            min-width: 0;
            transition: margin-left 0.25s ease;
        }

        .sidebar.collapsed ~ .app-workspace {
            margin-left: var(--sidebar-collapsed-width);
        }

        .top-app-header {
            height: var(--header-height);
            background: var(--surface-card);
            border-bottom: 1px solid var(--border-color);
            padding: 0 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            position: sticky;
            top: 0;
            z-index: 1400;
        }

        .header-title-wrap {
            display: flex;
            align-items: center;
            gap: 14px;
        }

        .mobile-menu-trigger {
            display: none;
            background: none;
            border: 1px solid var(--border-color);
            border-radius: 6px;
            width: 36px;
            height: 36px;
            font-size: 18px;
            cursor: pointer;
            align-items: center;
            justify-content: center;
            color: var(--text-primary);
        }

        .header-page-title {
            font-size: 16px;
            font-weight: 700;
            color: var(--text-primary);
        }

        .header-actions-wrap {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .logout-btn {
            padding: 7px 14px;
            background: #fee2e2;
            color: #b91c1c;
            border: 1px solid #fecaca;
            text-decoration: none;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 700;
            transition: 0.15s;
        }

        .logout-btn:hover {
            background: #dc2626;
            color: #fff;
        }

        .main-content {
            padding: 24px;
            max-width: 1400px;
            width: 100%;
            margin: 0 auto;
        }

        .view-section { display: none; }
        .view-section.active { display: block; }

        @media (max-width: 1024px) {
            .sidebar {
                transform: translateX(-100%);
                width: var(--sidebar-width) !important;
            }
            .sidebar.mobile-open {
                transform: translateX(0);
            }
            .app-workspace {
                margin-left: 0 !important;
            }
            .mobile-menu-trigger {
                display: inline-flex;
            }
            .sidebar-collapse-btn {
                display: none;
            }
            .sidebar-overlay {
                display: none;
                position: fixed;
                inset: 0;
                background: rgba(15,23,42,0.6);
                z-index: 1550;
            }
            .sidebar-overlay.active {
                display: block;
            }
        }

        /* Filter Panel & Multidimensional Controls */
        .filter-panel { background: var(--surface-card); border-radius: 12px; border: 1px solid var(--border-color); padding: 18px 20px; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
        .filter-panel-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 14px; }
        .filter-panel-title { font-size: 15px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px; }
        .dimension-selector-row { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 12px; }
        .dimension-btn { padding: 6px 14px; border: 1px solid var(--border-color); border-radius: 20px; background: #f8fafc; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; transition: 0.15s; }
        .dimension-btn:hover { background: #e2e8f0; color: var(--text-primary); }
        .dimension-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
        .dynamic-subfilters-row { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; background: #f8fafc; border: 1px solid var(--border-color); padding: 12px 14px; border-radius: 8px; }
        .filter-input-group { display: flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; color: var(--text-secondary); }
        .filter-input-group input, .filter-input-group select { padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 12px; background: #fff; }

        .export-actions-row { display: flex; gap: 8px; flex-wrap: wrap; margin-left: auto; }
        .btn-export-csv { background: var(--success); color: #fff; border: none; border-radius: 6px; padding: 8px 14px; font-size: 12px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; }
        .btn-export-pdf { background: var(--danger); color: #fff; border: none; border-radius: 6px; padding: 8px 14px; font-size: 12px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; }

        .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }
        .kpi-card { background: var(--surface-card); padding: 18px 20px; border-radius: 12px; border: 1px solid var(--border-color); box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
        .kpi-title { font-size: 11px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; margin-bottom: 6px; letter-spacing: 0.5px; }
        .kpi-value { font-size: 26px; font-weight: 800; color: var(--text-primary); }
        .kpi-card.alert-card { border-left: 4px solid var(--danger); }
        .kpi-card.success-card { border-left: 4px solid var(--success); }
        .kpi-card.info-card { border-left: 4px solid var(--primary); }

        .charts-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 24px; }
        .charts-full-row { margin-bottom: 24px; }
        @media (max-width: 900px) { .charts-grid { grid-template-columns: 1fr; } }
        .chart-box { background: var(--surface-card); padding: 20px; border-radius: 12px; border: 1px solid var(--border-color); box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
        .chart-title { font-size: 14px; font-weight: 700; margin-bottom: 16px; color: var(--text-primary); }

        .data-card { background: var(--surface-card); border-radius: 12px; border: 1px solid var(--border-color); overflow: hidden; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
        .data-card-header { padding: 16px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); font-size: 15px; font-weight: 700; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
        .table-responsive { width: 100%; overflow-x: auto; }
        table.data-table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
        table.data-table th { background: #f8fafc; padding: 12px 18px; border-bottom: 1px solid var(--border-color); color: var(--text-secondary); font-weight: 700; font-size: 12px; text-transform: uppercase; letter-spacing: 0.3px; }
        table.data-table td { padding: 14px 18px; border-bottom: 1px solid var(--border-color); vertical-align: middle; }
        table.data-table tr:hover { background: #f8fafc; }

        .badge { padding: 3px 8px; border-radius: 6px; font-weight: 700; text-transform: uppercase; font-size: 10px; display: inline-flex; align-items: center; gap: 4px; }
        .badge-verified, .badge-resolved, .badge-approved { background: #d1fae5; color: #065f46; border: 1px solid #a7f3d0; }
        .badge-dismissed, .badge-unverified, .badge-rejected { background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; }
        .badge-pending { background: #fef3c7; color: #b45309; border: 1px solid #fde68a; }

        .btn-primary, .btn-secondary, .btn-danger, .btn-success, .btn-warning { padding: 7px 14px; border: none; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; transition: 0.15s; }
        .btn-primary { background: var(--primary); color: #fff; }
        .btn-primary:hover { background: var(--primary-hover); }
        .btn-secondary { background: #f1f5f9; color: var(--text-secondary); border: 1px solid var(--border-color); }
        .btn-secondary:hover { background: #e2e8f0; }
        .btn-danger { background: var(--danger); color: #fff; }
        .btn-danger:hover { background: var(--danger-hover); }
        .btn-success { background: var(--success); color: #fff; }
        .btn-success:hover { background: #047857; }
        .btn-warning { background: var(--warning); color: #fff; }
        .btn-warning:hover { background: #b45309; }

        .feed-tabs-bar { display: flex; flex-wrap: wrap; gap: 8px; padding: 14px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); }
        .feed-tab-btn { padding: 6px 14px; border: 1px solid var(--border-color); border-radius: 20px; background: #fff; color: var(--text-secondary); font-size: 12px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; transition: 0.15s; }
        .feed-tab-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }

        /* Compact, Accessible Modals */
        .modal-overlay { display: none; position: fixed; inset: 0; background: rgba(15,23,42,0.65); z-index: 2000; align-items: flex-start; justify-content: center; overflow-y: auto; padding: max(16px, env(safe-area-inset-top, 16px)) 16px 24px 16px; }
        .modal-overlay.active { display: flex; }
        .modal-box { background: #fff; width: 100%; max-width: 520px; border-radius: 12px; margin: auto 0; max-height: calc(100vh - 48px); display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 20px 40px rgba(0,0,0,0.25); }
        .modal-box > form { display: flex; flex-direction: column; flex: 1; min-height: 0; }
        .modal-header { padding: 14px 20px; background: #ffffff; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; flex-shrink: 0; }
        .modal-title { font-size: 15px; font-weight: 700; color: var(--text-primary); }
        .modal-close { background: none; border: none; font-size: 22px; color: var(--text-muted); cursor: pointer; line-height: 1; }
        .modal-body { padding: 18px 20px; overflow-y: auto; flex: 1; min-height: 0; }
        .modal-footer { padding: 12px 20px; background: #f8fafc; border-top: 1px solid var(--border-color); display: flex; justify-content: flex-end; gap: 8px; flex-shrink: 0; }
        .form-group { margin-bottom: 12px; }
        label { display: block; font-size: 12px; font-weight: 700; color: #334155; margin-bottom: 5px; }
        input, textarea, select { width: 100%; padding: 8px 11px; border: 1px solid var(--border-color); border-radius: 6px; font-size: 13px; color: var(--text-primary); }
        input:focus, textarea:focus, select:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px rgba(2,132,199,0.1); }
    </style>
</head>
<body>

    <div class="sidebar-overlay" id="sidebarOverlay" onclick="App.toggleMobileSidebar()"></div>

    <!-- Left Collapsible Sidebar -->
    <aside class="sidebar" id="appSidebar">
        <div class="sidebar-brand">
            <div class="brand-text-wrap">
                <span class="brand-title">PWDB Portal</span>
                <span class="badge-sadmin-tag">Super Admin</span>
            </div>
            <button type="button" class="sidebar-collapse-btn" id="btnCollapseSidebar" title="Toggle Sidebar" onclick="App.toggleDesktopSidebar()">◀</button>
        </div>

        <nav class="sidebar-nav">
            <button type="button" class="nav-item-btn active" id="tabNavAnalytics" onclick="App.switchView('analytics')">
                <span class="nav-icon">📊</span>
                <span class="nav-label">Analytics & Exports</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavDossiers" onclick="App.switchView('dossiers')">
                <span class="nav-icon">📄</span>
                <span class="nav-label">Individual Dossiers</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavManagers" onclick="App.switchView('managers')">
                <span class="nav-icon">👨‍💼</span>
                <span class="nav-label">Manager Accounts</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavDeletions" onclick="App.switchView('deletions')">
                <span class="nav-icon">🗑️</span>
                <span class="nav-label">Deletion Safeguards</span>
                <span class="counter-badge" id="badgeDeletions">0</span>
            </button>
            <button type="button" class="nav-item-btn" id="tabNavSettings" onclick="App.switchView('settings')">
                <span class="nav-icon">⚙️</span>
                <span class="nav-label">System & Logs</span>
            </button>
        </nav>

        <div class="sidebar-footer">
            <div class="manager-info">
                <span class="manager-name"><?= htmlspecialchars($currentSuperAdmin['username']) ?></span>
                <span class="manager-sub">Super Admin</span>
            </div>
            <a href="logout.php?scope=super_admin" class="logout-btn" title="Sign Out">Exit</a>
        </div>
    </aside>

    <!-- Main Workspace -->
    <div class="app-workspace">
        <header class="top-app-header">
            <div class="header-title-wrap">
                <button type="button" class="mobile-menu-trigger" onclick="App.toggleMobileSidebar()">☰</button>
                <h1 class="header-page-title" id="activePageHeaderTitle">Multi-Dimensional Analytics</h1>
            </div>
            <div class="header-actions-wrap">
                <button type="button" class="btn-primary" onclick="App.openCreateManagerModal()">+ New Manager</button>
            </div>
        </header>

        <main class="main-content">
            <!-- 1. MULTI-DIMENSIONAL ANALYTICS & EXPORTS -->
            <section id="viewAnalytics" class="view-section active">
                <div class="filter-panel">
                    <div class="filter-panel-header">
                        <div class="filter-panel-title">
                            <span>🧭 Dimensional Analytics Filter</span>
                            <small style="color:#64748b; font-weight:normal;" id="analyticsWindowLabel">(All Time)</small>
                        </div>
                        <div class="export-actions-row">
                            <button type="button" class="btn-export-csv" onclick="App.exportCsvSummary()">📥 Export CSV Summary</button>
                            <button type="button" class="btn-export-pdf" onclick="App.exportPdfSummary()">📄 Export PDF Summary</button>
                        </div>
                    </div>

                    <div class="dimension-selector-row" id="dimensionSelectorBar">
                        <button type="button" class="dimension-btn active" data-dim="all" onclick="App.setDimension('all')">All Time</button>
                        <button type="button" class="dimension-btn" data-dim="day" onclick="App.setDimension('day')">Last 24 Hours</button>
                        <button type="button" class="dimension-btn" data-dim="week" onclick="App.setDimension('week')">Last 7 Days (Weekly)</button>
                        <button type="button" class="dimension-btn" data-dim="month" onclick="App.setDimension('month')">Last 30 Days (Monthly)</button>
                        <button type="button" class="dimension-btn" data-dim="year" onclick="App.setDimension('year')">Annual (<?= date('Y') ?>)</button>
                        <button type="button" class="dimension-btn" data-dim="specific_date" onclick="App.setDimension('specific_date')">Specific Date</button>
                        <button type="button" class="dimension-btn" data-dim="date_range" onclick="App.setDimension('date_range')">Date Range</button>
                        <button type="button" class="dimension-btn" data-dim="specific_year" onclick="App.setDimension('specific_year')">Specific Year</button>
                        <button type="button" class="dimension-btn" data-dim="year_range" onclick="App.setDimension('year_range')">Year Range</button>
                    </div>

                    <div class="dynamic-subfilters-row" id="dynamicSubfiltersRow">
                        <div class="filter-input-group" id="wrapSpecificDate" style="display:none;">
                            <label>Date:</label>
                            <input type="date" id="inputSpecificDate" value="<?= date('Y-m-d') ?>" onchange="App.reloadAnalytics()">
                        </div>
                        <div class="filter-input-group" id="wrapDateRange" style="display:none;">
                            <label>From:</label>
                            <input type="date" id="inputStartDate" value="<?= date('Y-m-d', strtotime('-6 days')) ?>" onchange="App.reloadAnalytics()">
                            <label>To:</label>
                            <input type="date" id="inputEndDate" value="<?= date('Y-m-d') ?>" onchange="App.reloadAnalytics()">
                        </div>
                        <div class="filter-input-group" id="wrapSpecificYear" style="display:none;">
                            <label>Year:</label>
                            <input type="number" id="inputSpecificYear" min="2000" max="2100" value="<?= date('Y') ?>" onchange="App.reloadAnalytics()" style="width:90px;">
                        </div>
                        <div class="filter-input-group" id="wrapYearRange" style="display:none;">
                            <label>From Year:</label>
                            <input type="number" id="inputStartYear" min="2000" max="2100" value="<?= ((int)date('Y') - 1) ?>" onchange="App.reloadAnalytics()" style="width:90px;">
                            <label>To Year:</label>
                            <input type="number" id="inputEndYear" min="2000" max="2100" value="<?= date('Y') ?>" onchange="App.reloadAnalytics()" style="width:90px;">
                        </div>

                        <div class="filter-input-group">
                            <label>Category:</label>
                            <select id="selectCategoryFilter" onchange="App.reloadAnalytics()">
                                <option value="0">All Categories</option>
                                <?php foreach ($categories as $c): ?>
                                    <option value="<?= htmlspecialchars($c['type_id']) ?>"><?= htmlspecialchars($c['type_name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="filter-input-group">
                            <label>Status:</label>
                            <select id="selectStatusFilter" onchange="App.reloadAnalytics()">
                                <option value="all">All Statuses</option>
                                <option value="unaddressed">Unaddressed</option>
                                <option value="acknowledged">Acknowledged</option>
                                <option value="on-going">On-going</option>
                                <option value="halted">Halted</option>
                                <option value="resolved">Resolved</option>
                                <option value="dismissed">Dismissed</option>
                            </select>
                        </div>

                        <button type="button" class="btn-secondary" onclick="App.resetAnalyticsFilter()">↺ Reset Filters</button>
                    </div>
                </div>

                <div class="kpi-grid">
                    <div class="kpi-card info-card"><div class="kpi-title">Total Filtered Posts</div><div class="kpi-value" id="kpiTotalPosts">0</div></div>
                    <div class="kpi-card alert-card"><div class="kpi-title">Active Hazards</div><div class="kpi-value" id="kpiHazards">0</div></div>
                    <div class="kpi-card success-card"><div class="kpi-title">Resolved Issues</div><div class="kpi-value" id="kpiResolved">0</div></div>
                    <div class="kpi-card"><div class="kpi-title">Dismissed</div><div class="kpi-value" id="kpiDismissed">0</div></div>
                    <div class="kpi-card alert-card"><div class="kpi-title">Unattended Pending</div><div class="kpi-value" id="kpiUnattended">0</div></div>
                    <div class="kpi-card"><div class="kpi-title">Citizens / Managers</div><div class="kpi-value" id="kpiAccounts">0 / 0</div></div>
                    <div class="kpi-card alert-card"><div class="kpi-title">Active Citizen Warnings</div><div class="kpi-value" id="kpiWarnings">0</div></div>
                    <div class="kpi-card"><div class="kpi-title">Engagement Ratio</div><div class="kpi-value" id="kpiEngagement">0.0</div></div>
                </div>

                <div class="charts-grid">
                    <div class="chart-box"><div class="chart-title">Posts by Issue Category</div><canvas id="categoryChart" height="230"></canvas></div>
                    <div class="chart-box"><div class="chart-title">Status Breakdown</div><canvas id="statusChart" height="230"></canvas></div>
                </div>

                <div class="charts-full-row">
                    <div class="chart-box"><div class="chart-title">Activity Trend Over Filtered Period</div><canvas id="trendChart" height="120"></canvas></div>
                </div>

                <div class="data-card">
                    <div class="data-card-header">
                        <span>Top Ranked Posts in Filtered Period</span>
                        <small style="color:#64748b;">Ranked by citizen community upvotes and testimonies</small>
                    </div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>ID</th><th>Title</th><th>Category</th><th>Verification</th><th>Status</th><th>Upvotes</th><th>Downvotes</th><th>Testimonies</th><th>Actions</th></tr></thead>
                            <tbody id="rankingsTableBody"><tr><td colspan="9" style="text-align:center;">Loading...</td></tr></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- 2. INDIVIDUAL COMPLAINT DOSSIERS -->
            <section id="viewDossiers" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Individual Complaint & Incident Dossiers</span>
                        <input type="text" id="dossierSearchInput" placeholder="Search post title or author..." oninput="App.handleDossierSearch(this.value)" style="max-width:260px; padding:6px 10px; border:1px solid #cbd5e1; border-radius:6px; font-size:12px;">
                    </div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>ID</th><th>Origin</th><th>Title</th><th>Category</th><th>Status</th><th>Author</th><th>Coordinates</th><th>Date</th><th>Downloads</th></tr></thead>
                            <tbody id="dossiersTableBody"><tr><td colspan="9" style="text-align:center;">Loading items...</td></tr></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- 3. MANAGER ACCOUNTS -->
            <section id="viewManagers" class="view-section">
                <div class="feed-tabs-bar" id="managerTabsBar">
                    <button type="button" class="feed-tab-btn active" data-mgr-tab="active" onclick="App.setManagerTab('active')">Active Managers</button>
                    <button type="button" class="feed-tab-btn" data-mgr-tab="deactivated" onclick="App.setManagerTab('deactivated')">Deactivated Managers Archive</button>
                    <button type="button" class="btn-primary" style="margin-left:auto;" onclick="App.openCreateManagerModal()">+ Create New Manager</button>
                </div>

                <div id="paneActiveManagers" class="data-card">
                    <div class="data-card-header">Manager Directory</div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>ID</th><th>Name</th><th>Username</th><th>Session Standing</th><th>Created At</th><th>Actions</th></tr></thead>
                            <tbody id="managersTableBody"><tr><td colspan="6" style="text-align:center;">Loading...</td></tr></tbody>
                        </table>
                    </div>
                </div>

                <div id="paneDeactivatedManagers" class="data-card" style="display:none;">
                    <div class="data-card-header">Deactivated Managers (Reversible Archive)</div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>Archive ID</th><th>Original ID</th><th>Name</th><th>Username</th><th>Reason</th><th>Deactivated At</th><th>1-Click Recovery</th></tr></thead>
                            <tbody id="deactManagersTableBody"><tr><td colspan="7" style="text-align:center;">Loading archive...</td></tr></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- 4. TWO-PARTY PERMANENT DELETION SAFEGUARDS -->
            <section id="viewDeletions" class="view-section">
                <div class="data-card">
                    <div class="data-card-header">
                        <span>Two-Party Permanent Account Deletion Safeguards Queue</span>
                        <small style="color:#64748b;">Enforces rule: Account deletion cannot be done one-sidedly.</small>
                    </div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>Ticket #</th><th>Target Role</th><th>Account ID</th><th>Username</th><th>Initiator</th><th>Reason</th><th>Status</th><th>Submitted</th><th>Decision</th></tr></thead>
                            <tbody id="deletionRequestsTableBody"><tr><td colspan="9" style="text-align:center;">Loading deletion queue...</td></tr></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- 5. SYSTEM SETTINGS & AUDIT LOGS -->
            <section id="viewSettings" class="view-section">
                <div class="data-card" style="margin-bottom:20px;">
                    <div class="data-card-header">Bootstrap Dummy Account Toggle</div>
                    <div style="padding: 20px;">
                        <label style="display:flex; align-items:center; gap:10px; font-size:14px; font-weight:600; cursor:pointer;">
                            <input type="checkbox" id="dummySettingToggle" onchange="App.toggleDummySetting(this)" style="width:auto;">
                            Allow Dummy Bootstrap Account (<code>admin_setup</code> / <code>setup123</code>)
                        </label>
                        <small style="color:#64748b; display:block; margin-top:6px;">
                            When disabled, the hardcoded emergency dummy account is completely blocked from accessing the system.
                        </small>
                    </div>
                </div>

                <div class="data-card">
                    <div class="data-card-header">
                        <span>System Audit Trail</span>
                        <select id="logAccountTypeFilter" onchange="App.loadLogs()" style="max-width:200px; padding:6px 10px; border:1px solid #cbd5e1; border-radius:6px; font-size:12px;">
                            <option value="all">All Account Types</option>
                            <option value="SUPER_ADMIN">Super Admin Only</option>
                            <option value="MANAGER">Manager Only</option>
                            <option value="USER">User Only</option>
                        </select>
                    </div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>Log ID</th><th>Account</th><th>Action</th><th>Status</th><th>Details</th><th>IP & Agent</th><th>Timestamp</th></tr></thead>
                            <tbody id="logsTableBody"><tr><td colspan="7" style="text-align:center;">Loading logs...</td></tr></tbody>
                        </table>
                    </div>
                </div>
            </section>
        </main>
    </div>

    <!-- CREATE MANAGER MODAL -->
    <div class="modal-overlay" id="createManagerModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Create Manager Account</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('createManagerModal')">&times;</button>
            </div>
            <form onsubmit="App.submitCreateManager(event)">
                <div class="modal-body">
                    <div class="form-group"><label>First Name *</label><input type="text" name="fname" required></div>
                    <div class="form-group"><label>Last Name *</label><input type="text" name="lname" required></div>
                    <div class="form-group"><label>Manager Username *</label><input type="text" name="username" required autocomplete="off"></div>
                    <div class="form-group"><label>Password (min. 8 characters) *</label><input type="password" name="password" minlength="8" required></div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('createManagerModal')">Cancel</button>
                    <button type="submit" class="btn-primary" id="btnCreateManagerSubmit">Create Manager</button>
                </div>
            </form>
        </div>
    </div>

    <!-- DEACTIVATE MANAGER MODAL -->
    <div class="modal-overlay" id="deactivateManagerModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Deactivate Manager Account</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('deactivateManagerModal')">&times;</button>
            </div>
            <form onsubmit="App.submitDeactivateManager(event)">
                <input type="hidden" name="target_id" id="deactTargetManagerId">
                <div class="modal-body">
                    <p style="font-size:13px; color:#475569; margin-bottom:12px;">
                        Deactivating Manager: <strong id="deactTargetManagerLabel"></strong><br>
                        <em>Manager accounts require no prior warnings. This account can be reinstated at any time using 1-Click Recovery.</em>
                    </p>
                    <div class="form-group">
                        <label>Reason for Deactivation *</label>
                        <textarea name="reason" rows="3" required placeholder="State reason for deactivating this manager..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('deactivateManagerModal')">Cancel</button>
                    <button type="submit" class="btn-danger">Deactivate Manager</button>
                </div>
            </form>
        </div>
    </div>

    <!-- RESOLVE TWO-PARTY DELETION MODAL -->
    <div class="modal-overlay" id="resolveDeletionModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Authorize Permanent Account Deletion</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('resolveDeletionModal')">&times;</button>
            </div>
            <form onsubmit="App.submitResolveDeletion(event)">
                <input type="hidden" name="deletion_id" id="resolveDeletionIdInput">
                <div class="modal-body">
                    <p style="font-size:13px; color:#475569; margin-bottom:12px;">
                        Target: <strong id="resolveDeletionTargetLabel"></strong><br>
                        Reason Stated: <span id="resolveDeletionReasonText"></span>
                    </p>
                    <div class="form-group">
                        <label>Super Admin Decision *</label>
                        <select name="decision" required>
                            <option value="approve">Approve & Execute Permanent Deletion</option>
                            <option value="reject">Reject Deletion Request</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Audit Resolution Note *</label>
                        <textarea name="resolution_note" rows="2" required placeholder="State audit reasoning for authorization or rejection..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('resolveDeletionModal')">Cancel</button>
                    <button type="submit" class="btn-danger">Authorize Decision</button>
                </div>
            </form>
        </div>
    </div>

    <!-- REQUEST MANAGER PERMANENT DELETION MODAL -->
    <div class="modal-overlay" id="requestManagerDeletionModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 class="modal-title">Initiate Manager Permanent Deletion</h3>
                <button type="button" class="modal-close" onclick="App.closeModal('requestManagerDeletionModal')">&times;</button>
            </div>
            <form onsubmit="App.submitRequestManagerDeletion(event)">
                <input type="hidden" name="target_id" id="reqDelTargetManagerId">
                <div class="modal-body">
                    <p style="font-size:13px; color:#475569; margin-bottom:12px;">
                        Target Manager: <strong id="reqDelTargetManagerLabel"></strong><br>
                        <small style="color:#b91c1c;">Safeguard rule: Permanent deletion requires confirmation by a second party before the record is destroyed.</small>
                    </p>
                    <div class="form-group">
                        <label>Reason for Permanent Removal *</label>
                        <textarea name="reason" rows="3" required placeholder="State reason for permanent deletion..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn-secondary" onclick="App.closeModal('requestManagerDeletionModal')">Cancel</button>
                    <button type="submit" class="btn-danger">Initiate Deletion Request</button>
                </div>
            </form>
        </div>
    </div>

    <script>
    class SuperAdminCommandCenter {
        constructor() {
            this.api = 'super_admin_handler.php';
            this.currentSuperAdminId = <?= (int)$currentSuperAdmin['super_admin_id'] ?>;
            this.activeDimension = 'all';
            this.charts = { category: null, status: null, trend: null };
            this.cachedAnalytics = null;
            this.activeManagerTab = 'active';
            this.dossierSearchTimer = null;
            this.heartbeatTimer = null;

            this.pageTitles = {
                'analytics': 'Multi-Dimensional Analytics & Exports',
                'dossiers': 'Individual Complaint Dossiers',
                'managers': 'Manager Accounts & Reversible Archive',
                'deletions': 'Two-Party Permanent Deletion Safeguards',
                'settings': 'System Settings & Audit Trail'
            };
        }

        init() {
            this.initHeartbeat();
            this.loadAnalytics();
            this.loadDeletionQueue();
        }

        toggleDesktopSidebar() {
            const sidebar = document.getElementById('appSidebar');
            const btn = document.getElementById('btnCollapseSidebar');
            const isCollapsed = sidebar.classList.toggle('collapsed');
            btn.textContent = isCollapsed ? '▶' : '◀';
            if (this.charts.category) this.charts.category.resize();
            if (this.charts.status) this.charts.status.resize();
            if (this.charts.trend) this.charts.trend.resize();
        }

        toggleMobileSidebar() {
            const sidebar = document.getElementById('appSidebar');
            const overlay = document.getElementById('sidebarOverlay');
            const isOpen = sidebar.classList.toggle('mobile-open');
            overlay.classList.toggle('active', isOpen);
        }

        initHeartbeat() {
            this.heartbeatTimer = setInterval(async () => {
                try {
                    const res = await fetch(`${this.api}?action=ping_session`);
                    if (res.status === 401) {
                        alert('Super Admin session expired or invalidated.');
                        window.location.href = 'super_admin_login.php';
                    }
                } catch (e) {
                    // Ignore transient network errors
                }
            }, 15000);
        }

        switchView(view) {
            document.querySelectorAll('.view-section').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.nav-item-btn').forEach(el => el.classList.remove('active'));

            const cap = view.charAt(0).toUpperCase() + view.slice(1);
            document.getElementById(`tabNav${cap}`)?.classList.add('active');
            document.getElementById(`view${cap}`)?.classList.add('active');
            document.getElementById('activePageHeaderTitle').textContent = this.pageTitles[view] || 'Super Admin Console';

            const sidebar = document.getElementById('appSidebar');
            if (sidebar.classList.contains('mobile-open')) {
                this.toggleMobileSidebar();
            }

            if (view === 'analytics') this.loadAnalytics();
            if (view === 'dossiers') this.loadDossierItems();
            if (view === 'managers') this.loadManagers();
            if (view === 'deletions') this.loadDeletionQueue();
            if (view === 'settings') { this.loadDummySetting(); this.loadLogs(); }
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
                alert('Session expired. Redirecting to login.');
                window.location.href = 'super_admin_login.php';
                return { status: 'error', message: 'Unauthorized' };
            }
            return await res.json();
        }

        // ==========================================
        // MULTI-DIMENSIONAL ANALYTICS CONTROLLER
        // ==========================================
        setDimension(dim) {
            this.activeDimension = dim;
            document.querySelectorAll('#dimensionSelectorBar .dimension-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-dim') === dim);
            });

            document.getElementById('wrapSpecificDate').style.display = (dim === 'specific_date') ? 'flex' : 'none';
            document.getElementById('wrapDateRange').style.display    = (dim === 'date_range')    ? 'flex' : 'none';
            document.getElementById('wrapSpecificYear').style.display = (dim === 'specific_year') ? 'flex' : 'none';
            document.getElementById('wrapYearRange').style.display    = (dim === 'year_range')    ? 'flex' : 'none';

            this.loadAnalytics();
        }

        buildAnalyticsQueryString(baseAction = 'get_analytics') {
            const p = new URLSearchParams();
            p.set('action', baseAction);
            p.set('dimension', this.activeDimension);

            if (this.activeDimension === 'specific_date') {
                p.set('specific_date', document.getElementById('inputSpecificDate').value);
            } else if (this.activeDimension === 'date_range') {
                p.set('start_date', document.getElementById('inputStartDate').value);
                p.set('end_date', document.getElementById('inputEndDate').value);
            } else if (this.activeDimension === 'specific_year') {
                p.set('specific_year', document.getElementById('inputSpecificYear').value);
            } else if (this.activeDimension === 'year_range') {
                p.set('start_year', document.getElementById('inputStartYear').value);
                p.set('end_year', document.getElementById('inputEndYear').value);
            }

            const cat = document.getElementById('selectCategoryFilter').value;
            const st  = document.getElementById('selectStatusFilter').value;
            if (cat !== '0') p.set('type_id', cat);
            if (st !== 'all') p.set('status_filter', st);

            return p.toString();
        }

        reloadAnalytics() {
            this.loadAnalytics();
        }

        resetAnalyticsFilter() {
            document.getElementById('selectCategoryFilter').value = '0';
            document.getElementById('selectStatusFilter').value   = 'all';
            this.setDimension('all');
        }

        async loadAnalytics() {
            const qs = this.buildAnalyticsQueryString('get_analytics');
            const res = await fetch(`${this.api}?${qs}`);
            const d = await res.json();

            if (d.status === 'success') {
                this.cachedAnalytics = d;
                document.getElementById('analyticsWindowLabel').textContent = `(${d.filter.label})`;

                const k = d.kpis;
                document.getElementById('kpiTotalPosts').textContent  = k.total_posts;
                document.getElementById('kpiHazards').textContent     = k.hazards;
                document.getElementById('kpiResolved').textContent    = k.resolved;
                document.getElementById('kpiDismissed').textContent   = k.dismissed;
                document.getElementById('kpiUnattended').textContent  = k.unattended;
                document.getElementById('kpiAccounts').textContent    = `${k.citizens} / ${k.managers}`;
                document.getElementById('kpiWarnings').textContent    = k.active_warnings;
                document.getElementById('kpiEngagement').textContent  = k.engagement_ratio;

                this.renderCharts(d);
                this.renderRankings(d.rankings || []);
            }
        }

        renderCharts(d) {
            const catCtx = document.getElementById('categoryChart').getContext('2d');
            this.charts.category?.destroy();
            this.charts.category = new Chart(catCtx, {
                type: 'bar',
                data: {
                    labels: d.category_data.map(c => c.type_name),
                    datasets: [{
                        label: 'Posts',
                        data: d.category_data.map(c => c.count),
                        backgroundColor: d.category_data.map(c => c.pin_color || '#0284c7')
                    }]
                },
                options: { responsive: true, plugins: { legend: { display: false } } }
            });

            const stCtx = document.getElementById('statusChart').getContext('2d');
            this.charts.status?.destroy();
            const s = d.status_data;
            this.charts.status = new Chart(stCtx, {
                type: 'doughnut',
                data: {
                    labels: ['Unaddressed', 'Acknowledged', 'On-going', 'Halted', 'Resolved', 'Dismissed'],
                    datasets: [{
                        data: [s.unaddressed, s.acknowledged, s.ongoing, s.halted, s.resolved, s.dismissed],
                        backgroundColor: ['#64748b', '#7c3aed', '#0284c7', '#d97706', '#059669', '#dc2626']
                    }]
                },
                options: { responsive: true }
            });

            const trCtx = document.getElementById('trendChart').getContext('2d');
            this.charts.trend?.destroy();
            this.charts.trend = new Chart(trCtx, {
                type: 'line',
                data: {
                    labels: d.trend_data.map(t => t.period_bucket),
                    datasets: [
                        { label: 'Total Activity', data: d.trend_data.map(t => t.total_created), borderColor: '#0284c7', backgroundColor: 'rgba(2,132,199,0.1)', fill: true, tension: 0.2 },
                        { label: 'Resolved', data: d.trend_data.map(t => t.resolved_cnt), borderColor: '#059669', borderDash: [4, 4], fill: false, tension: 0.2 }
                    ]
                },
                options: { responsive: true, maintainAspectRatio: false }
            });
        }

        renderRankings(rankings) {
            const tbody = document.getElementById('rankingsTableBody');
            if (!rankings.length) {
                tbody.innerHTML = '<tr><td colspan="9" style="text-align:center; color:#64748b;">No posts in this filtered dimension.</td></tr>';
                return;
            }

            tbody.innerHTML = rankings.map(r => `
                <tr>
                    <td>#${r.post_id}</td>
                    <td><strong>${this.escape(r.title)}</strong></td>
                    <td><span class="badge" style="background:${r.pin_color}; color:#fff;">${this.escape(r.type_name)}</span></td>
                    <td><span class="badge badge-${r.verification_state}">${r.verification_state}</span></td>
                    <td>${this.escape(r.status)}</td>
                    <td style="color:#059669; font-weight:700;">▲ ${r.upvotes}</td>
                    <td style="color:#dc2626; font-weight:700;">▼ ${r.downvotes}</td>
                    <td>💬 ${r.testimonies_count}</td>
                    <td>
                        <button type="button" class="btn-secondary" style="padding:3px 8px; font-size:11px;" onclick="App.downloadIndividualPdf(${r.post_id}, '${r.origin_table}')">PDF</button>
                        <button type="button" class="btn-secondary" style="padding:3px 8px; font-size:11px;" onclick="App.downloadIndividualCsv(${r.post_id}, '${r.origin_table}')">CSV</button>
                    </td>
                </tr>
            `).join('');
        }

        exportCsvSummary() {
            const qs = this.buildAnalyticsQueryString('export_csv');
            window.location.href = `${this.api}?${qs}`;
        }

        async exportPdfSummary() {
            const qs = this.buildAnalyticsQueryString('get_pdf_summary_payload');
            const res = await fetch(`${this.api}?${qs}`);
            const d = await res.json();

            if (d.status !== 'success') {
                alert(d.message || 'Failed to generate PDF payload.');
                return;
            }

            const { jsPDF } = window.jspdf;
            const doc = new jsPDF('p', 'pt', 'a4');
            const a = d.analytics;

            doc.setFontSize(16);
            doc.text("PWDB Portal - Super Admin Summary Report", 40, 40);

            doc.setFontSize(10);
            doc.setTextColor(100);
            doc.text(`Generated: ${d.generated_at} by ${d.generated_by} | Filter Window: ${a.filter.label}`, 40, 58);

            doc.autoTable({
                startY: 72,
                theme: 'grid',
                head: [['Total Posts', 'Active Hazards', 'Resolved', 'Dismissed', 'Unattended', 'Citizens/Managers', 'Warnings']],
                body: [[
                    a.kpis.total_posts,
                    a.kpis.hazards,
                    a.kpis.resolved,
                    a.kpis.dismissed,
                    a.kpis.unattended,
                    `${a.kpis.citizens} / ${a.kpis.managers}`,
                    a.kpis.active_warnings
                ]],
                styles: { fontSize: 9, halign: 'center' },
                headStyles: { fillColor: [15, 23, 42] }
            });

            const posts = d.posts || [];
            const bodyRows = posts.map(p => [
                `#${p.post_id}`,
                p.title,
                p.type_name,
                p.status,
                p.author_username,
                `▲${p.upvotes} / ▼${p.downvotes} (💬${p.testimonies_count})`,
                p.event_at
            ]);

            doc.autoTable({
                startY: doc.lastAutoTable.finalY + 16,
                head: [['ID', 'Title', 'Category', 'Status', 'Author', 'Engagement', 'Date']],
                body: bodyRows.length ? bodyRows : [['-', 'No posts in filtered dimension', '-', '-', '-', '-', '-']],
                styles: { fontSize: 8 },
                headStyles: { fillColor: [2, 132, 199] }
            });

            doc.save(`PWDB_Summary_${d.analytics.filter.dimension}_${Date.now()}.pdf`);
        }

        // ==========================================
        // INDIVIDUAL COMPLAINT DOSSIERS
        // ==========================================
        async loadDossierItems(search = '') {
            const qs = this.buildAnalyticsQueryString('get_reportable_items') + (search ? `&search=${encodeURIComponent(search)}` : '');
            const res = await fetch(`${this.api}?${qs}`);
            const d = await res.json();

            const tbody = document.getElementById('dossiersTableBody');
            if (d.status === 'success' && d.items) {
                if (!d.items.length) {
                    tbody.innerHTML = '<tr><td colspan="9" style="text-align:center; color:#64748b;">No items match this search.</td></tr>';
                    return;
                }
                tbody.innerHTML = d.items.map(p => `
                    <tr>
                        <td>#${p.post_id}</td>
                        <td><span class="badge" style="background:#f1f5f9; color:#334155;">${p.origin_table}</span></td>
                        <td><strong>${this.escape(p.title)}</strong></td>
                        <td><span class="badge" style="background:${p.pin_color}; color:#fff;">${this.escape(p.type_name)}</span></td>
                        <td><span class="badge badge-${p.status}">${p.status}</span></td>
                        <td>@${this.escape(p.author_username)}</td>
                        <td><small>${p.latitude}, ${p.longitude}</small></td>
                        <td><small>${p.event_at}</small></td>
                        <td>
                            <button type="button" class="btn-secondary" style="padding:3px 8px; font-size:11px;" onclick="App.downloadIndividualPdf(${p.post_id}, '${p.origin_table}')">📄 PDF</button>
                            <button type="button" class="btn-secondary" style="padding:3px 8px; font-size:11px;" onclick="App.downloadIndividualCsv(${p.post_id}, '${p.origin_table}')">📥 CSV</button>
                        </td>
                    </tr>
                `).join('');
            }
        }

        handleDossierSearch(val) {
            clearTimeout(this.dossierSearchTimer);
            this.dossierSearchTimer = setTimeout(() => this.loadDossierItems(val.trim()), 300);
        }

        downloadIndividualCsv(postId, originTable) {
            window.location.href = `${this.api}?action=export_individual_csv&post_id=${postId}&origin_table=${encodeURIComponent(originTable)}`;
        }

        async downloadIndividualPdf(postId, originTable) {
            const res = await fetch(`${this.api}?action=get_individual_report&post_id=${postId}&origin_table=${encodeURIComponent(originTable)}`);
            const d = await res.json();

            if (d.status !== 'success') {
                alert(d.message || 'Could not fetch complaint dossier.');
                return;
            }

            const { jsPDF } = window.jspdf;
            const doc = new jsPDF('p', 'pt', 'a4');
            const p = d.post;

            doc.setFontSize(16);
            doc.text("PWDB Portal - Complaint Dossier", 40, 40);

            doc.setFontSize(10);
            doc.setTextColor(100);
            doc.text(`Record #${p.post_id} (${p.origin_table}) | Generated: ${d.generated_at} by ${d.generated_by}`, 40, 56);

            doc.autoTable({
                startY: 70,
                theme: 'plain',
                body: [
                    ['Title:', p.title],
                    ['Category:', p.type_name || 'Issue'],
                    ['Status:', `${p.status} (Verification: ${p.verification_state})`],
                    ['Author:', `@${p.author_username} ${p.author_fullname ? '(' + p.author_fullname + ')' : ''}`],
                    ['Location:', `${p.latitude}, ${p.longitude} (Stakeholders: ${p.stakeholders || 'N/A'})`],
                    ['Description:', p.description],
                    ['Manager Note:', p.explanation || 'None'],
                    ['Engagement:', `▲ ${p.upvotes} Upvotes | ▼ ${p.downvotes} Downvotes`]
                ],
                styles: { fontSize: 9 }
            });

            const testimonies = d.testimonies || [];
            const tRows = testimonies.map(t => [
                `#${t.testimony_id}`,
                `@${t.username}`,
                t.stance.toUpperCase(),
                t.statement,
                t.created_at
            ]);

            doc.autoTable({
                startY: doc.lastAutoTable.finalY + 14,
                head: [['Testimony #', 'Username', 'Stance', 'Statement', 'Submitted At']],
                body: tRows.length ? tRows : [['-', 'No community testimonies recorded', '-', '-', '-']],
                styles: { fontSize: 8 },
                headStyles: { fillColor: [124, 58, 237] }
            });

            const reports = d.reports || [];
            const rRows = reports.map(r => [
                `#${r.report_id}`,
                `@${r.reporter_username}`,
                r.reason,
                r.status.toUpperCase(),
                r.reported_at
            ]);

            doc.autoTable({
                startY: doc.lastAutoTable.finalY + 14,
                head: [['Report #', 'Reporter', 'Violation Reason', 'Status', 'Reported At']],
                body: rRows.length ? rRows : [['-', 'No moderation reports lodged', '-', '-', '-']],
                styles: { fontSize: 8 },
                headStyles: { fillColor: [185, 28, 28] }
            });

            doc.save(`PWDB_Complaint_${p.origin_table}_${p.post_id}.pdf`);
        }

        // ==========================================
        // MANAGER ACCOUNTS & 1-CLICK RECOVERY
        // ==========================================
        setManagerTab(tab) {
            this.activeManagerTab = tab;
            document.querySelectorAll('#managerTabsBar .feed-tab-btn').forEach(btn => {
                btn.classList.toggle('active', btn.getAttribute('data-mgr-tab') === tab);
            });
            document.getElementById('paneActiveManagers').style.display     = (tab === 'active') ? 'block' : 'none';
            document.getElementById('paneDeactivatedManagers').style.display = (tab === 'deactivated') ? 'block' : 'none';

            if (tab === 'active') this.loadManagers();
            else this.loadDeactivatedManagers();
        }

        async loadManagers() {
            const d = await this.request('get_managers');
            const tbody = document.getElementById('managersTableBody');
            if (d.status === 'success' && d.managers) {
                if (!d.managers.length) {
                    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;">No managers found.</td></tr>';
                    return;
                }
                tbody.innerHTML = d.managers.map(m => {
                    const isOnline = parseInt(m.is_active, 10) === 1;
                    return `
                        <tr>
                            <td>#${m.manager_id}</td>
                            <td><strong>${this.escape(m.fname + ' ' + m.lname)}</strong></td>
                            <td>@${this.escape(m.username)}</td>
                            <td><span class="badge ${isOnline ? 'badge-verified' : 'badge-pending'}">${isOnline ? '🟢 Online' : '⚪ Offline'}</span></td>
                            <td><small>${m.created_at}</small></td>
                            <td>
                                <div style="display:flex; gap:6px;">
                                    ${isOnline ? `<button type="button" class="btn-secondary" onclick="App.killManagerSession(${m.manager_id})">Force Logout</button>` : ''}
                                    <button type="button" class="btn-warning" onclick="App.openDeactivateManagerModal(${m.manager_id}, '@${this.escape(m.username)}')">Deactivate</button>
                                    <button type="button" class="btn-danger" onclick="App.openRequestManagerDeletionModal(${m.manager_id}, '@${this.escape(m.username)}')">Delete Request</button>
                                </div>
                            </td>
                        </tr>
                    `;
                }).join('');
            }
        }

        async loadDeactivatedManagers() {
            const d = await this.request('get_deactivated_managers');
            const tbody = document.getElementById('deactManagersTableBody');
            if (d.status === 'success' && d.deactivated_managers) {
                if (!d.deactivated_managers.length) {
                    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;">No deactivated managers in archive.</td></tr>';
                    return;
                }
                tbody.innerHTML = d.deactivated_managers.map(d => `
                    <tr>
                        <td>#${d.id}</td>
                        <td>Original #${d.original_manager_id}</td>
                        <td><strong>${this.escape(d.fname + ' ' + d.lname)}</strong></td>
                        <td>@${this.escape(d.username)}</td>
                        <td><small>${this.escape(d.reason)}</small></td>
                        <td><small>${d.deactivated_at}</small></td>
                        <td>
                            <button type="button" class="btn-success" onclick="App.recoverManager(${d.id}, '@${this.escape(d.username)}')">
                                ↺ 1-Click Recover
                            </button>
                        </td>
                    </tr>
                `).join('');
            }
        }

        openCreateManagerModal() {
            this.openModal('createManagerModal');
        }

        async submitCreateManager(e) {
            e.preventDefault();
            const btn = document.getElementById('btnCreateManagerSubmit');
            btn.disabled = true;

            const fd = new FormData(e.target);
            const d = await this.request('create_manager', 'POST', fd);
            btn.disabled = false;

            if (d.status === 'success') {
                alert('Manager account created successfully!');
                this.closeModal('createManagerModal');
                e.target.reset();
                this.loadManagers();
            } else {
                alert(d.message);
            }
        }

        openDeactivateManagerModal(mgrId, label) {
            document.getElementById('deactTargetManagerId').value = mgrId;
            document.getElementById('deactTargetManagerLabel').textContent = label;
            document.querySelector('#deactivateManagerModal textarea[name="reason"]').value = '';
            this.openModal('deactivateManagerModal');
        }

        async submitDeactivateManager(e) {
            e.preventDefault();
            const d = await this.request('deactivate_manager', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                alert('Manager account deactivated and archived.');
                this.closeModal('deactivateManagerModal');
                this.loadManagers();
            } else {
                alert(d.message);
            }
        }

        async recoverManager(archiveId, username) {
            if (!confirm(`Reinstate ${username}? This will restore their active manager account with their original ID.`)) return;
            const fd = new FormData();
            fd.append('id', archiveId);
            const d = await this.request('recover_manager', 'POST', fd);
            if (d.status === 'success') {
                alert(`${username} reinstated successfully!`);
                this.loadDeactivatedManagers();
            } else {
                alert(d.message);
            }
        }

        async killManagerSession(mgrId) {
            const fd = new FormData();
            fd.append('manager_id', mgrId);
            await this.request('kill_manager_session', 'POST', fd);
            this.loadManagers();
        }

        // ==========================================
        // TWO-PARTY DELETION SAFEGUARDS
        // ==========================================
        async loadDeletionQueue() {
            const d = await this.request('get_deletion_requests');
            const tbody = document.getElementById('deletionRequestsTableBody');
            const badge = document.getElementById('badgeDeletions');

            if (d.status === 'success' && d.deletion_requests) {
                const pending = d.deletion_requests.filter(r => r.status === 'pending');
                if (badge) badge.textContent = pending.length;

                if (!d.deletion_requests.length) {
                    tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;">No account deletion requests logged.</td></tr>';
                    return;
                }

                tbody.innerHTML = d.deletion_requests.map(r => {
                    const isPending = (r.status === 'pending');
                    const isSelfInitiatedByThisAdmin = (r.initiated_by_role === 'super_admin' && parseInt(r.initiated_by_id, 10) === this.currentSuperAdminId);
                    const canCountersign = isPending && !isSelfInitiatedByThisAdmin;

                    return `
                        <tr>
                            <td>#${r.deletion_id}</td>
                            <td><span class="badge" style="background:#f1f5f9; color:#334155;">${r.target_role.toUpperCase()}</span></td>
                            <td>#${r.target_account_id}</td>
                            <td><strong>@${this.escape(r.target_username)}</strong></td>
                            <td><small>${r.initiated_by_role.toUpperCase()} #${r.initiated_by_id}</small></td>
                            <td><small>${this.escape(r.reason)}</small></td>
                            <td><span class="badge badge-${r.status}">${r.status.toUpperCase()}</span></td>
                            <td><small>${r.created_at}</small></td>
                            <td>
                                ${canCountersign ? `
                                    <button type="button" class="btn-danger" onclick="App.openResolveDeletionModal(${r.deletion_id}, '@${this.escape(r.target_username)}', '${this.escape(r.reason)}')">
                                        🛡️ Authorize
                                    </button>
                                ` : (isPending && isSelfInitiatedByThisAdmin ? `
                                    <button type="button" class="btn-secondary" style="font-size:11px;" onclick="App.cancelDeletionRequest(${r.deletion_id})">Cancel Request</button>
                                ` : `<small style="color:#64748b;">Resolved</small>`)}
                            </td>
                        </tr>
                    `;
                }).join('');
            }
        }

        openRequestManagerDeletionModal(mgrId, label) {
            document.getElementById('reqDelTargetManagerId').value = mgrId;
            document.getElementById('reqDelTargetManagerLabel').textContent = label;
            document.querySelector('#requestManagerDeletionModal textarea[name="reason"]').value = '';
            this.openModal('requestManagerDeletionModal');
        }

        async submitRequestManagerDeletion(e) {
            e.preventDefault();
            const d = await this.request('request_manager_deletion', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                alert(d.message);
                this.closeModal('requestManagerDeletionModal');
                this.loadDeletionQueue();
            } else {
                alert(d.message);
            }
        }

        openResolveDeletionModal(delId, label, reason) {
            document.getElementById('resolveDeletionIdInput').value = delId;
            document.getElementById('resolveDeletionTargetLabel').textContent = label;
            document.getElementById('resolveDeletionReasonText').textContent = reason;
            document.querySelector('#resolveDeletionModal textarea[name="resolution_note"]').value = '';
            this.openModal('resolveDeletionModal');
        }

        async submitResolveDeletion(e) {
            e.preventDefault();
            if (!confirm('Execute this deletion authorization? If approved, the account and its records will be permanently deleted.')) return;
            const d = await this.request('resolve_deletion_request', 'POST', new FormData(e.target));
            if (d.status === 'success') {
                alert('Deletion request resolved.');
                this.closeModal('resolveDeletionModal');
                this.loadDeletionQueue();
                this.loadManagers();
            } else {
                alert(d.message);
            }
        }

        async cancelDeletionRequest(delId) {
            if (!confirm('Cancel this deletion ticket?')) return;
            const fd = new FormData();
            fd.append('deletion_id', delId);
            const d = await this.request('cancel_deletion_request', 'POST', fd);
            if (d.status === 'success') {
                alert('Request cancelled.');
                this.loadDeletionQueue();
            } else {
                alert(d.message);
            }
        }

        // ==========================================
        // SYSTEM SETTINGS & AUDIT LOGS
        // ==========================================
        async loadDummySetting() {
            const d = await this.request('get_dummy_setting');
            if (d.status === 'success') {
                document.getElementById('dummySettingToggle').checked = !!d.is_enabled;
            }
        }

        async toggleDummySetting(cb) {
            const fd = new FormData();
            fd.append('status', cb.checked ? '1' : '0');
            await this.request('toggle_dummy_setting', 'POST', fd);
        }

        async loadLogs() {
            const type = document.getElementById('logAccountTypeFilter').value;
            const d = await this.request(`get_logs&account_type=${encodeURIComponent(type)}`);
            const tbody = document.getElementById('logsTableBody');

            if (d.status === 'success' && d.logs) {
                if (!d.logs.length) {
                    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;">No audit logs found.</td></tr>';
                    return;
                }
                tbody.innerHTML = d.logs.map(l => `
                    <tr>
                        <td>#${l.log_id}</td>
                        <td>${l.account_type || 'GUEST'} #${l.account_id || 0}</td>
                        <td><strong>${l.action}</strong></td>
                        <td><span class="badge badge-${l.status === 'SUCCESS' ? 'verified' : 'rejected'}">${l.status}</span></td>
                        <td><small>${this.escape(l.details || 'N/A')}</small></td>
                        <td><small>${l.ip_address}</small></td>
                        <td><small>${l.logged_at}</small></td>
                    </tr>
                `).join('');
            }
        }

        openModal(id) { document.getElementById(id).classList.add('active'); }
        closeModal(id) { document.getElementById(id).classList.remove('active'); }
        escape(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]); }
    }

    const App = new SuperAdminCommandCenter();
    document.addEventListener('DOMContentLoaded', () => App.init());
    </script>
</body>
</html>