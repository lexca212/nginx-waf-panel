<?php
session_start();

$confDir      = '/data/conf';
$vhostsPath   = $confDir . '/vhosts.conf.template';
$rulesPath    = $confDir . '/custom-rules.conf';
$wafContainer = getenv('WAF_CONTAINER') ?: 'nginx-waf';

$startMarker = '# === BACKENDS START ===';
$endMarker   = '# === BACKENDS END ===';

function ensureConfigFiles(string $confDir, string $vhostsPath, string $rulesPath, string $startMarker, string $endMarker): void
{
    if (!is_dir($confDir)) {
        @mkdir($confDir, 0755, true);
    }

    if (!file_exists($vhostsPath)) {
        $defaultVhosts = "{$startMarker}\n{$endMarker}\n";
        @file_put_contents($vhostsPath, $defaultVhosts);
    }

    if (!file_exists($rulesPath)) {
        $defaultRules = "# Aturan pengecualian kustom ModSecurity CRS\n"
            . "# Contoh: SecRuleRemoveById 942100\n";
        @file_put_contents($rulesPath, $defaultRules);
    }
}

ensureConfigFiles($confDir, $vhostsPath, $rulesPath, $startMarker, $endMarker);

function parseBackends(string $content, string $startMarker, string $endMarker): array
{
    $backends = [];
    $patternBlock = '/' . preg_quote($startMarker, '/') . '(.*?)' . preg_quote($endMarker, '/') . '/s';
    if (!preg_match($patternBlock, $content, $blockMatch)) {
        return $backends;
    }

    $section = $blockMatch[1];
    $patternItem = '/server\s*\{\s*listen\s+8080;\s*server_name\s+([^;]+);\s*location\s+\/\s*\{\s*proxy_pass\s+([^;]+);/m';
    if (preg_match_all($patternItem, $section, $matches, PREG_SET_ORDER)) {
        foreach ($matches as $m) {
            $backends[] = [
                'domain' => trim($m[1]),
                'target' => trim($m[2]),
            ];
        }
    }
    return $backends;
}

function renderVhosts(array $backends, string $startMarker, string $endMarker): string
{
    $blocks = [];
    foreach ($backends as $b) {
        $domain = $b['domain'];
        $target = $b['target'];
        $blocks[] = <<<NGINX
server {
    listen 8080;
    server_name {$domain};

    location / {
        proxy_pass {$target};
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
NGINX;
    }
    $inner = implode("\n", $blocks);
    return "{$startMarker}\n{$inner}\n{$endMarker}\n";
}

function runCmd(string $cmd): array
{
    $output = [];
    $code = 0;
    exec($cmd . ' 2>&1', $output, $code);
    return [$code === 0, implode("\n", $output)];
}

function reloadWaf(string $container): array
{
    [$okCopy, $outCopy] = runCmd(
        "docker exec " . escapeshellarg($container) .
        " cp /etc/nginx/templates/conf.d/vhosts.conf.template /etc/nginx/conf.d/vhosts.conf"
    );
    if (!$okCopy) {
        return [false, "Gagal menyalin konfigurasi vhost:\n" . $outCopy];
    }

    [$okTest, $outTest] = runCmd("docker exec " . escapeshellarg($container) . " nginx -t");
    if (!$okTest) {
        return [false, "Nginx config error:\n" . $outTest];
    }

    [$okReload, $outReload] = runCmd("docker exec " . escapeshellarg($container) . " nginx -s reload");
    if (!$okReload) {
        return [false, "Reload gagal:\n" . $outReload];
    }

    return [true, "Konfigurasi Nginx WAF valid dan berhasil di-reload."];
}

function parseLogEntries(string $rawLogs): array
{
    $entries = [];
    $lines = preg_split('/\r?\n/', trim($rawLogs));

    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '') {
            continue;
        }

        if (str_starts_with($line, '{')) {
            $json = json_decode($line, true);
            if (is_array($json)) {
                $tx = $json['transaction'] ?? [];
                $msgs = $tx['messages'] ?? [];
                $firstMsg = $msgs[0]['message'] ?? 'ModSecurity Event';
                $ruleId = $msgs[0]['details']['ruleId'] ?? '-';
                $uri = $tx['request']['uri'] ?? '-';
                $clientIp = $tx['client_ip'] ?? '-';
                $time = $tx['time_stamp'] ?? '-';
                $status = $tx['response']['http_code'] ?? 'LOG';

                $entries[] = [
                    'time'    => $time,
                    'status'  => (string)$status,
                    'rule_id' => (string)$ruleId,
                    'target'  => "{$clientIp} → {$uri}",
                    'message' => $firstMsg,
                    'raw'     => $line,
                ];
                continue;
            }
        }

        $time = '-';
        if (preg_match('/^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})/', $line, $mTime)) {
            $time = $mTime[1];
        }

        $status = 'INFO';
        if (str_contains($line, 'Access denied with code 403') || preg_match('/\s403\s/', $line)) {
            $status = '403 BLOCK';
        } elseif (str_contains($line, '[error]')) {
            $status = 'ERROR';
        } elseif (str_contains($line, '[warn]')) {
            $status = 'WARN';
        } elseif (str_contains($line, 'ModSecurity')) {
            $status = 'MODSEC';
        }

        $ruleId = '-';
        if (preg_match('/\[id\s+"([^"]+)"\]/', $line, $mId)) {
            $ruleId = $mId[1];
        }

        $message = $line;
        if (preg_match('/ModSecurity:\s*(.+?)(?:\s*\[hostname|\s*\[file|\s*,?\s*client:|$)/', $line, $mMsg)) {
            $message = trim($mMsg[1]);
        }

        $target = '-';
        $ip = '';
        $uri = '';
        if (preg_match('/client:\s*([^\s,]+)/', $line, $mIp)) {
            $ip = $mIp[1];
        }
        if (preg_match('/request:\s*"[^"]+\s+([^\s"]+)/', $line, $mUri)) {
            $uri = $mUri[1];
        }
        if ($ip !== '' || $uri !== '') {
            $target = trim($ip . ($uri !== '' ? " → {$uri}" : ''));
        }

        $entries[] = [
            'time'    => $time,
            'status'  => $status,
            'rule_id' => $ruleId,
            'target'  => $target,
            'message' => $message,
            'raw'     => $line,
        ];
    }

    return array_reverse(array_slice($entries, -60));
}

function getWafLogs(string $container): array
{
    [$ok, $out] = runCmd("docker logs --tail 250 " . escapeshellarg($container));
    if (!$ok) {
        return [
            'entries' => [],
            'raw'     => "Gagal membaca log container:\n" . $out,
        ];
    }

    $lines = preg_split('/\r?\n/', $out);
    $filtered = array_filter($lines, function ($line) {
        return str_contains($line, '403')
            || str_contains($line, 'ModSecurity')
            || str_contains($line, '[id ')
            || str_contains($line, '[error]')
            || str_contains($line, '[warn]');
    });

    $filteredText = !empty($filtered) ? implode("\n", array_slice(array_values($filtered), -120)) : '';
    $entries = parseLogEntries($filteredText);

    return [
        'entries' => $entries,
        'raw'     => $filteredText !== '' ? $filteredText : "Belum ada log blokir / ModSecurity / error terbaru.",
    ];
}

function flash(string $type, string $msg): void
{
    $_SESSION['flash'] = ['type' => $type, 'msg' => $msg];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $currentVhosts = file_exists($vhostsPath) ? file_get_contents($vhostsPath) : '';
    $backends = parseBackends($currentVhosts, $startMarker, $endMarker);

    if ($action === 'add_backend') {
        $domain = trim($_POST['domain'] ?? '');
        $target = trim($_POST['target'] ?? '');

        if ($domain === '' || $target === '') {
            flash('error', 'Domain dan Target Backend wajib diisi.');
        } elseif (!preg_match('/^[a-zA-Z0-9.-]+$/', $domain)) {
            flash('error', 'Format domain tidak valid.');
        } elseif (!preg_match('/^https?:\/\/.+$/', $target)) {
            flash('error', 'Target harus diawali http:// atau https://');
        } else {
            $backends = array_values(array_filter($backends, fn($b) => $b['domain'] !== $domain));
            $backends[] = ['domain' => $domain, 'target' => $target];
            file_put_contents($vhostsPath, renderVhosts($backends, $startMarker, $endMarker));
            [$ok, $msg] = reloadWaf($wafContainer);
            flash($ok ? 'success' : 'error', $msg);
        }
    } elseif ($action === 'delete_backend') {
        $domain = trim($_POST['domain'] ?? '');
        $backends = array_values(array_filter($backends, fn($b) => $b['domain'] !== $domain));
        file_put_contents($vhostsPath, renderVhosts($backends, $startMarker, $endMarker));
        [$ok, $msg] = reloadWaf($wafContainer);
        flash($ok ? 'success' : 'error', $msg);
    } elseif ($action === 'save_rules') {
        $rulesText = $_POST['rules'] ?? '';
        file_put_contents($rulesPath, $rulesText);
        [$ok, $msg] = reloadWaf($wafContainer);
        flash($ok ? 'success' : 'error', $msg);
    }

    header('Location: /');
    exit;
}

$flashData = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

$vhostsContent = file_exists($vhostsPath) ? file_get_contents($vhostsPath) : '';
$rulesContent  = file_exists($rulesPath) ? file_get_contents($rulesPath) : '';
$backends      = parseBackends($vhostsContent, $startMarker, $endMarker);
$logData       = getWafLogs($wafContainer);
$logEntries    = $logData['entries'];
$rawLogs       = $logData['raw'];
?>
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Nginx WAF Panel (PHP)</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    .container { max-width: 1120px; margin: auto; }
    .card { background: #1e293b; padding: 20px; border-radius: 10px; margin-bottom: 20px; border: 1px solid #334155; }
    .card-header { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
    h1, h2 { margin: 0; }
    label { display: block; margin-bottom: 6px; font-size: 13px; color: #cbd5e1; }
    input, textarea, button { padding: 8px 12px; border-radius: 6px; border: 1px solid #334155; font-size: 14px; }
    input, textarea { background: #0f172a; color: #f8fafc; width: 100%; box-sizing: border-box; }
    button { background: #2563eb; color: #fff; border: none; cursor: pointer; font-weight: 600; }
    button:hover { background: #1d4ed8; }
    button.danger { background: #dc2626; }
    button.danger:hover { background: #b91c1c; }
    button.secondary { background: #334155; color: #e2e8f0; }
    button.secondary:hover { background: #475569; }
    .row { display: grid; grid-template-columns: 1fr 1fr auto; gap: 10px; align-items: end; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; background: #162032; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
    .badge-block { background: #7f1d1d; color: #fecaca; }
    .badge-warn { background: #78350f; color: #fde68a; }
    .badge-info { background: #1e3a8a; color: #bfdbfe; }
    .rule-pill { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0f172a; border: 1px solid #475569; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #93c5fd; }
    .msg-text { word-break: break-word; line-height: 1.45; }
    .muted { color: #94a3b8; font-size: 12px; white-space: nowrap; }
    pre { background: #090d16; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; line-height: 1.5; border: 1px solid #1e293b; }
    .flash { padding: 10px 14px; border-radius: 6px; margin-bottom: 16px; white-space: pre-line; }
    .flash.success { background: #14532d; color: #dcfce7; }
    .flash.error { background: #7f1d1d; color: #fee2e2; }
    .hidden { display: none; }
    @media (max-width: 720px) {
      .row { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>Nginx ModSecurity WAF Panel</h1>
    <p class="muted" style="margin-top: 6px; margin-bottom: 18px;">Kelola target backend, aturan pengecualian CRS, dan pantau event ModSecurity secara terstruktur.</p>

    <?php if ($flashData): ?>
      <div class="flash <?= htmlspecialchars($flashData['type'], ENT_QUOTES) ?>">
        <?= htmlspecialchars($flashData['msg'], ENT_QUOTES) ?>
      </div>
    <?php endif; ?>

    <div class="card">
      <div class="card-header">
        <h2>Tambah / Perbarui Backend</h2>
      </div>
      <form class="row" method="post" action="/">
        <input type="hidden" name="action" value="add_backend" />
        <div>
          <label>Domain / Hostname</label>
          <input type="text" name="domain" placeholder="app2.domainanda.com" required />
        </div>
        <div>
          <label>Target Backend URL</label>
          <input type="text" name="target" placeholder="http://host.docker.internal:8000" required />
        </div>
        <button type="submit">Simpan &amp; Reload</button>
      </form>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Domain</th>
              <th>Target Backend</th>
              <th style="width: 90px;">Aksi</th>
            </tr>
          </thead>
          <tbody>
            <?php if (empty($backends)): ?>
              <tr><td colspan="3">Belum ada backend terdaftar.</td></tr>
            <?php else: ?>
              <?php foreach ($backends as $b): ?>
                <tr>
                  <td><strong><?= htmlspecialchars($b['domain'], ENT_QUOTES) ?></strong></td>
                  <td><code><?= htmlspecialchars($b['target'], ENT_QUOTES) ?></code></td>
                  <td>
                    <form method="post" action="/" style="display:inline;">
                      <input type="hidden" name="action" value="delete_backend" />
                      <input type="hidden" name="domain" value="<?= htmlspecialchars($b['domain'], ENT_QUOTES) ?>" />
                      <button type="submit" class="danger">Hapus</button>
                    </form>
                  </td>
                </tr>
              <?php endforeach; ?>
            <?php endif; ?>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Aturan Kustom ModSecurity (custom-rules.conf)</h2>
      </div>
      <form method="post" action="/">
        <input type="hidden" name="action" value="save_rules" />
        <textarea name="rules" rows="8"><?= htmlspecialchars($rulesContent, ENT_QUOTES) ?></textarea>
        <br /><br />
        <button type="submit">Simpan Aturan &amp; Reload</button>
      </form>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Log Blokir &amp; ModSecurity</h2>
        <div style="display:flex; gap:8px;">
          <button type="button" class="secondary" onclick="toggleView('table')">Tampilan Tabel</button>
          <button type="button" class="secondary" onclick="toggleView('raw')">Raw Log</button>
          <button type="button" class="secondary" onclick="location.reload()">Refresh</button>
        </div>
      </div>

      <div id="view-table" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Waktu</th>
              <th>Status</th>
              <th>Rule ID</th>
              <th>Klien / URI</th>
              <th>Pesan / Detail</th>
            </tr>
          </thead>
          <tbody>
            <?php if (empty($logEntries)): ?>
              <tr>
                <td colspan="5"><?= htmlspecialchars($rawLogs, ENT_QUOTES) ?></td>
              </tr>
            <?php else: ?>
              <?php foreach ($logEntries as $item): ?>
                <?php
                  $badgeClass = 'badge-info';
                  if (str_contains($item['status'], '403') || $item['status'] === 'ERROR') {
                      $badgeClass = 'badge-block';
                  } elseif ($item['status'] === 'WARN' || $item['status'] === 'MODSEC') {
                      $badgeClass = 'badge-warn';
                  }
                ?>
                <tr>
                  <td class="muted"><?= htmlspecialchars($item['time'], ENT_QUOTES) ?></td>
                  <td><span class="badge <?= $badgeClass ?>"><?= htmlspecialchars($item['status'], ENT_QUOTES) ?></span></td>
                  <td>
                    <?php if ($item['rule_id'] !== '-'): ?>
                      <span class="rule-pill"><?= htmlspecialchars($item['rule_id'], ENT_QUOTES) ?></span>
                    <?php else: ?>
                      <span class="muted">-</span>
                    <?php endif; ?>
                  </td>
                  <td class="muted"><?= htmlspecialchars($item['target'], ENT_QUOTES) ?></td>
                  <td class="msg-text"><?= htmlspecialchars($item['message'], ENT_QUOTES) ?></td>
                </tr>
              <?php endforeach; ?>
            <?php endif; ?>
          </tbody>
        </table>
      </div>

      <div id="view-raw" class="hidden">
        <pre><?= htmlspecialchars($rawLogs, ENT_QUOTES) ?></pre>
      </div>
    </div>
  </div>

  <script>
    function toggleView(mode) {
      const tableEl = document.getElementById('view-table');
      const rawEl = document.getElementById('view-raw');
      if (mode === 'raw') {
        tableEl.classList.add('hidden');
        rawEl.classList.remove('hidden');
      } else {
        rawEl.classList.add('hidden');
        tableEl.classList.remove('hidden');
      }
    }
  </script>
</body>
</html>