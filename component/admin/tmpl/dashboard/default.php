<?php
declare(strict_types=1);

defined('_JEXEC') or die;

use Joomla\CMS\HTML\HTMLHelper;
use Joomla\CMS\Session\Session;
use UAServer\Component\UABackdoor\Administrator\Model\I18n;
use UAServer\Component\UABackdoor\Administrator\Model\PayBoxLicense;
use UAServer\Component\UABackdoor\Administrator\Model\Updater;

HTMLHelper::_('bootstrap.tab');

$uk = I18n::isUk();
$t = static fn (string $k): string => I18n::t($k);
$token = Session::getFormToken();
$esc = static fn ($v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');

$scanned = (int) ($this->report['scanned'] ?? 0);
$findings = is_array($this->report['findings'] ?? null) ? $this->report['findings'] : [];
$dbFindings = is_array($this->report['database'] ?? null) ? $this->report['database'] : [];
$users = is_array($this->report['users'] ?? null) ? $this->report['users'] : [];
$tasks = is_array($this->report['tasks'] ?? null) ? $this->report['tasks'] : [];
$currentSchedule = (string) ($this->settings['schedule'] ?? 'off');
$recipients = is_array($this->status['recipients'] ?? null) ? $this->status['recipients'] : [];
$hasUpdate = !empty($this->updateInfo['has_update']);
$isPro = PayBoxLicense::isPro();
$buyerEmail = PayBoxLicense::buyerEmail();
?>
<style>
  .uabg-tabs .tab-pane { display: none; }
  .uabg-tabs .tab-pane.active { display: block; }
  .uabg-tabs .nav-link { cursor: pointer; }
  .uabg-step-card { border-left: 4px solid #cbd5e1; background: #f8fafc; }
  .uabg-step-card.is-ok { border-left-color: #16a34a; background: #f0fdf4; }
  .uabg-step-card.is-fail { border-left-color: #dc2626; background: #fef2f2; }
</style>
<div class="container-fluid py-2 uabg-tabs">
  <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
    <div>
      <h1 class="h3 mb-0"><?php echo $esc($t('title')); ?> <small class="text-muted fs-6">2.1.0</small>
        <span class="badge <?php echo $isPro ? 'bg-success' : 'bg-secondary'; ?> ms-2"><?php echo $isPro ? 'PRO' : 'Free'; ?></span>
      </h1>
      <div class="small text-muted"><?php echo $esc($t('subtitle')); ?> · <?php echo $esc($t('lang_badge')); ?></div>
    </div>
    <div id="uabg-notice" class="small fw-semibold text-muted"></div>
  </div>

  <?php if ($hasUpdate): ?>
    <div class="alert alert-warning d-flex flex-wrap align-items-center justify-content-between gap-2">
      <div>
        <strong><?php echo $esc($t('update_available')); ?>: v<?php echo $esc($this->updateInfo['latest'] ?? ''); ?></strong>
        <span class="small ms-2">(<?php echo $uk ? 'поточна' : 'installed'; ?>: v2.1.0)</span>
      </div>
      <a class="btn btn-sm btn-dark" href="index.php?option=com_installer&amp;view=updates"><?php echo $uk ? 'Оновити через Joomla' : 'Update through Joomla'; ?></a>
    </div>
  <?php endif; ?>

  <?php if (!$isPro && ($this->checkoutUrl !== '' || $this->privatUrl !== '')): ?>
    <div class="alert alert-primary d-flex flex-wrap align-items-center justify-content-between gap-2">
      <div>
        <strong><?php echo $uk ? 'Доступна PRO-версія UA Backdoor Guard' : 'UA Backdoor Guard PRO is available'; ?></strong>
        <?php if ($this->proPrice !== ''): ?> · <span class="fw-semibold"><?php echo $esc($this->proPrice); ?></span><?php endif; ?>
        <div class="small"><?php echo $uk ? 'Автоматична активація за email адміністратора після оплати через UA Project Manager / Pay Box.' : 'Automatic activation by admin email after payment via UA Project Manager / Pay Box.'; ?></div>
      </div>
      <div class="d-flex flex-wrap gap-2">
        <?php if ($this->checkoutUrl !== ''): ?>
          <a class="btn btn-sm btn-primary" href="<?php echo $esc($this->checkoutUrl); ?>" target="_blank" rel="noopener noreferrer"><?php echo $esc($t('btn_buy_freemius')); ?></a>
        <?php endif; ?>
        <?php if ($this->privatUrl !== ''): ?>
          <a class="btn btn-sm btn-outline-primary" href="<?php echo $esc($this->privatUrl); ?>" target="_blank" rel="noopener noreferrer"><?php echo $uk ? 'Приват Конверт' : 'Privat Konvert'; ?></a>
        <?php endif; ?>
      </div>
    </div>
  <?php endif; ?>

  <div id="uabg-demo-banner" class="alert alert-warning <?php echo $this->activeDemo ? '' : 'd-none'; ?> d-flex flex-wrap align-items-center justify-content-between gap-2">
    <div>
      <strong><?php echo $uk ? 'Демо-режим активний!' : 'Demo mode active!'; ?></strong>
      <span class="small d-block"><?php echo $esc($t('paused_banner')); ?></span>
    </div>
    <button type="button" class="btn btn-sm btn-danger uabg-cleanup-trigger"><?php echo $esc($t('btn_cleanup_selftest')); ?></button>
  </div>

  <ul class="nav nav-tabs" role="tablist" id="uabg-tablist">
    <li class="nav-item" role="presentation"><button class="nav-link active" data-uabg-tab="#uabg-scan" data-bs-toggle="tab" data-bs-target="#uabg-scan" type="button" role="tab"><?php echo $esc($t('tab_scan')); ?></button></li>
    <li class="nav-item" role="presentation"><button class="nav-link" data-uabg-tab="#uabg-selftest" data-bs-toggle="tab" data-bs-target="#uabg-selftest" type="button" role="tab"><?php echo $esc($t('tab_selftest')); ?></button></li>
    <li class="nav-item" role="presentation"><button class="nav-link" data-uabg-tab="#uabg-quarantine" data-bs-toggle="tab" data-bs-target="#uabg-quarantine" type="button" role="tab"><?php echo $esc($t('tab_quarantine')); ?> (<?php echo count($this->quarantine); ?>)</button></li>
    <li class="nav-item" role="presentation"><button class="nav-link" data-uabg-tab="#uabg-log" data-bs-toggle="tab" data-bs-target="#uabg-log" type="button" role="tab"><?php echo $esc($t('tab_log')); ?> (<?php echo count($this->log); ?>)</button></li>
    <li class="nav-item" role="presentation"><button class="nav-link" data-uabg-tab="#uabg-pro" data-bs-toggle="tab" data-bs-target="#uabg-pro" type="button" role="tab"><?php echo $esc($t('tab_pro')); ?></button></li>
    <li class="nav-item" role="presentation"><button class="nav-link" data-uabg-tab="#uabg-settings" data-bs-toggle="tab" data-bs-target="#uabg-settings" type="button" role="tab"><?php echo $esc($t('tab_settings')); ?></button></li>
    <li class="nav-item" role="presentation"><button class="nav-link" data-uabg-tab="#uabg-status" data-bs-toggle="tab" data-bs-target="#uabg-status" type="button" role="tab"><?php echo $esc($t('tab_status')); ?></button></li>
  </ul>

  <div class="tab-content border border-top-0 bg-white p-3">
    <section class="tab-pane active" id="uabg-scan" role="tabpanel">
      <p class="mb-2">
        <?php echo $uk ? 'Перевірено файлів:' : 'Files scanned:'; ?> <strong><?php echo $scanned; ?></strong> ·
        <?php echo $uk ? 'Знахідок у файлах:' : 'File findings:'; ?> <strong><?php echo count($findings); ?></strong> ·
        <?php echo $uk ? 'У базі даних:' : 'Database hits:'; ?> <strong><?php echo count($dbFindings); ?></strong>
      </p>
      <div class="progress mb-2" style="height: 18px;">
        <div id="uabg-progress" class="progress-bar" style="width: 0%"></div>
      </div>
      <p id="uabg-status-text" class="small text-muted"><?php echo $uk ? 'Готово до сканування' : 'Ready to scan'; ?></p>
      <div class="d-flex gap-2 mb-3">
        <button id="uabg-start" type="button" class="btn btn-primary"><?php echo $esc($t('btn_start_scan')); ?></button>
        <button id="uabg-stop" type="button" class="btn btn-danger"><?php echo $esc($t('btn_stop_scan')); ?></button>
      </div>

      <table class="table table-striped table-sm">
        <thead><tr><th><?php echo $uk ? 'Рівень' : 'Severity'; ?></th><th><?php echo $uk ? 'Шлях' : 'Path'; ?></th><th><?php echo $uk ? 'Причина' : 'Reason'; ?></th><th><?php echo $uk ? 'Дія' : 'Action'; ?></th></tr></thead>
        <tbody>
          <?php foreach ($findings as $f): ?>
            <tr>
              <td><?php echo $esc($f['severity'] ?? ''); ?></td>
              <td><code><?php echo $esc($f['path'] ?? ''); ?></code></td>
              <td><?php echo $esc($f['message'] ?? ''); ?></td>
              <td>
                <?php if (!empty($f['quarantinable'])): ?>
                  <button type="button" class="btn btn-sm btn-warning uabg-qfile" data-path="<?php echo $esc($f['absolute'] ?? ''); ?>"><?php echo $uk ? 'У карантин' : 'Quarantine'; ?></button>
                <?php else: ?>
                  <span class="text-muted small"><?php echo $uk ? 'Ядро Joomla' : 'Joomla Core'; ?></span>
                <?php endif; ?>
              </td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>

      <h3 class="h5 mt-4"><?php echo $uk ? 'База даних' : 'Database'; ?></h3>
      <ul><?php foreach ($dbFindings as $row): ?><li><?php echo $esc($row); ?></li><?php endforeach; ?></ul>

      <h3 class="h5 mt-3">Super Users</h3>
      <ul><?php foreach ($users as $row): ?><li><?php echo $esc($row); ?></li><?php endforeach; ?></ul>

      <h3 class="h5 mt-3"><?php echo $uk ? 'Завдання планувальника' : 'Scheduled Tasks'; ?></h3>
      <ul><?php foreach ($tasks as $row): ?><li><?php echo $esc($row); ?></li><?php endforeach; ?></ul>
    </section>

    <section class="tab-pane" id="uabg-selftest" role="tabpanel">
      <h2 class="h5 mb-1"><?php echo $esc($t('selftest_title')); ?></h2>
      <p class="small text-muted mb-3"><?php echo $esc($t('selftest_desc')); ?></p>

      <div class="row g-2 align-items-end mb-3 p-3 rounded bg-light border">
        <div class="col-md-4">
          <label class="form-label small fw-semibold mb-1"><?php echo $uk ? 'Режим перевірки' : 'Test mode'; ?></label>
          <select id="uabg-selftest-runmode" class="form-select">
            <option value="auto"><?php echo $esc($t('mode_auto')); ?></option>
            <option value="paused"><?php echo $esc($t('mode_paused')); ?></option>
          </select>
        </div>
        <div class="col-md-3">
          <label class="form-label small fw-semibold mb-1"><?php echo $uk ? 'Обсяг маркерів' : 'Scope'; ?></label>
          <select id="uabg-selftest-mode" class="form-select">
            <option value="both"><?php echo $uk ? 'Файл (/tmp) + БД (#__content)' : 'File (/tmp) + DB (#__content)'; ?></option>
            <option value="file"><?php echo $uk ? 'Лише файл (/tmp)' : 'File only (/tmp)'; ?></option>
            <option value="database"><?php echo $uk ? 'Лише БД (#__content)' : 'DB only (#__content)'; ?></option>
          </select>
        </div>
        <div class="col-md-5 d-flex flex-wrap gap-3 align-items-center pb-1">
          <label class="form-check-label small">
            <input id="uabg-selftest-waf" class="form-check-input me-1" type="checkbox" checked>
            <?php echo $uk ? 'Тест WAF (403)' : 'WAF probe (403)'; ?>
          </label>
          <label class="form-check-label small">
            <input id="uabg-selftest-email" class="form-check-input me-1" type="checkbox" checked>
            <?php echo $uk ? 'Тест листа' : 'Email alert'; ?>
          </label>
        </div>
        <div class="col-12 d-flex flex-wrap gap-2 mt-2">
          <button id="uabg-run-selftest" type="button" class="btn btn-success"><?php echo $esc($t('btn_run_selftest')); ?></button>
          <button id="uabg-cleanup-selftest" type="button" class="btn btn-outline-danger uabg-cleanup-trigger"><?php echo $esc($t('btn_cleanup_selftest')); ?></button>
        </div>
      </div>

      <div id="uabg-selftest-summary" class="mb-3 d-none"></div>
      <div id="uabg-selftest-steps" class="d-grid gap-2"></div>

      <?php if (!empty($this->lastSelfTest['steps'])): ?>
        <div class="mt-3 pt-3 border-top small text-muted">
          <?php echo $uk ? 'Останній збережений результат:' : 'Last saved run:'; ?>
          <strong><?php echo (int) ($this->lastSelfTest['passed_count'] ?? 0); ?> / <?php echo (int) ($this->lastSelfTest['total_count'] ?? count($this->lastSelfTest['steps'])); ?></strong> ·
          <?php echo (int) ($this->lastSelfTest['duration_ms'] ?? 0); ?> ms ·
          <?php echo $esc($this->lastSelfTest['started_at'] ?? ''); ?>
        </div>
      <?php endif; ?>
    </section>

    <section class="tab-pane" id="uabg-quarantine" role="tabpanel">
      <table class="table table-sm">
        <thead><tr><th><?php echo $uk ? 'Початковий шлях' : 'Original Path'; ?></th><th><?php echo $uk ? 'Дата' : 'Date'; ?></th><th><?php echo $uk ? 'Розмір' : 'Size'; ?></th><th><?php echo $uk ? 'Фрагмент' : 'Preview'; ?></th><th><?php echo $uk ? 'Дії' : 'Actions'; ?></th></tr></thead>
        <tbody>
          <?php foreach ($this->quarantine as $q): ?>
            <tr>
              <td><code><?php echo $esc($q['path'] ?? ''); ?></code></td>
              <td><?php echo $esc($q['date'] ?? ''); ?></td>
              <td><?php echo number_format((int) ($q['size'] ?? 0)); ?> B</td>
              <td><details><summary><?php echo $uk ? 'Переглянути' : 'Inspect'; ?></summary><pre class="small mb-0"><?php echo $esc($q['preview'] ?? ''); ?></pre></details></td>
              <td>
                <button type="button" class="btn btn-sm btn-success uabg-restore" data-id="<?php echo $esc($q['id'] ?? ''); ?>"><?php echo $uk ? 'Відновити' : 'Restore'; ?></button>
                <button type="button" class="btn btn-sm btn-danger uabg-deleteq" data-id="<?php echo $esc($q['id'] ?? ''); ?>"><?php echo $uk ? 'Видалити' : 'Delete'; ?></button>
              </td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </section>

    <section class="tab-pane" id="uabg-log" role="tabpanel">
      <button id="uabg-clearlog" type="button" class="btn btn-danger btn-sm mb-3"><?php echo $uk ? 'Очистити журнал' : 'Clear Log'; ?></button>
      <table class="table table-sm">
        <thead><tr><th><?php echo $uk ? 'Дата (UTC)' : 'Date (UTC)'; ?></th><th><?php echo $uk ? 'Подія' : 'Event'; ?></th><th>URI</th><th>IP</th></tr></thead>
        <tbody>
          <?php foreach ($this->log as $r): ?>
            <tr>
              <td><?php echo $esc($r['date'] ?? ''); ?></td>
              <td><?php echo $esc($r['type'] ?? ''); ?></td>
              <td><code><?php echo $esc($r['uri'] ?? ''); ?></code></td>
              <td><?php echo $esc($r['ip'] ?? ''); ?></td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </section>

    <section class="tab-pane" id="uabg-pro" role="tabpanel">
      <div class="row g-3">
        <div class="col-lg-7">
          <div class="p-3 border rounded bg-light">
            <h2 class="h5 mb-2">UA Project Manager / Pay Box</h2>
            <p class="small text-muted mb-2"><?php echo $esc($t('pro_desc')); ?></p>
            <p class="mb-2">
              <?php echo $uk ? 'Статус:' : 'Status:'; ?>
              <strong id="uabg-pro-state" class="<?php echo $isPro ? 'text-success' : 'text-secondary'; ?>">
                <?php echo $esc($isPro ? $t('pro_active') : $t('pro_free')); ?>
              </strong>
            </p>
            <p class="small text-muted mb-3">
              Email: <code><?php echo $esc($buyerEmail !== '' ? $buyerEmail : '-'); ?></code> ·
              Domain: <code><?php echo $esc(PayBoxLicense::siteDomain()); ?></code>
              <?php if ($this->proPrice !== ''): ?> · <?php echo $uk ? 'Ціна:' : 'Price:'; ?> <strong><?php echo $esc($this->proPrice); ?></strong><?php endif; ?>
            </p>
            <div class="d-flex flex-wrap gap-2 mb-3">
              <?php if ($this->checkoutUrl !== ''): ?>
                <a class="btn btn-primary" href="<?php echo $esc($this->checkoutUrl); ?>" target="_blank" rel="noopener noreferrer"><?php echo $esc($t('btn_buy_freemius')); ?></a>
              <?php endif; ?>
              <button type="button" id="uabg-check-license" class="btn btn-outline-primary"><?php echo $esc($t('btn_check_payment')); ?></button>
            </div>

            <div class="border-top pt-3 mt-2">
              <h3 class="h6 mb-2"><?php echo $esc($t('privat_title')); ?></h3>
              <form id="uabg-privat-form" class="row g-2">
                <div class="col-md-4"><input class="form-control form-control-sm" name="identity" placeholder="<?php echo $uk ? 'Нік або ПІБ' : 'Name / Nick'; ?>"></div>
                <div class="col-md-4"><input class="form-control form-control-sm" name="email" type="email" value="<?php echo $esc($buyerEmail); ?>" placeholder="Email"></div>
                <div class="col-md-4"><input class="form-control form-control-sm" name="crimea" placeholder="<?php echo $esc($t('privat_crimea_label')); ?>"></div>
                <div class="col-12">
                  <button type="submit" class="btn btn-sm btn-outline-dark"><?php echo $esc($t('privat_send')); ?></button>
                  <span id="uabg-privat-result" class="small ms-2"></span>
                </div>
              </form>
            </div>
          </div>
        </div>
        <div class="col-lg-5">
          <div class="p-3 border rounded">
            <h2 class="h5 mb-2"><?php echo $uk ? 'Оновлення з GitHub' : 'GitHub Updates'; ?></h2>
            <p class="small mb-2">
              <?php echo $uk ? 'Поточна версія:' : 'Installed version:'; ?> <strong>v<?php echo $esc(Updater::CURRENT_VERSION); ?></strong><br>
              <?php echo $uk ? 'Остання на GitHub:' : 'Latest on GitHub:'; ?> <strong id="uabg-upd-latest">v<?php echo $esc($this->updateInfo['latest'] ?? Updater::CURRENT_VERSION); ?></strong>
            </p>
            <div id="uabg-upd-msg" class="small text-muted mb-3">
              <?php echo $esc($hasUpdate ? $t('update_available') : $t('update_latest')); ?>
            </div>
            <div class="d-flex flex-wrap gap-2">
              <button type="button" id="uabg-check-update" class="btn btn-outline-secondary btn-sm"><?php echo $esc($t('btn_check_update')); ?></button>
              <a id="uabg-upd-link" class="btn btn-dark btn-sm <?php echo $hasUpdate ? '' : 'd-none'; ?>" href="<?php echo $esc($this->updateInfo['download_url'] ?? 'https://github.com/portallcomua/UA-Backdoor-Joomla/releases/latest'); ?>" target="_blank" rel="noopener noreferrer">
                <?php echo $esc($t('btn_open_release')); ?>
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="tab-pane" id="uabg-settings" role="tabpanel">
      <form id="uabg-settingsform" class="row g-3 mb-4">
        <div class="col-md-3">
          <label class="form-label"><?php echo $uk ? 'Ліміт файлів' : 'File Limit'; ?></label>
          <input class="form-control" name="file_limit" type="number" value="<?php echo $esc((int) ($this->settings['file_limit'] ?? 50000)); ?>">
        </div>
        <div class="col-md-3">
          <label class="form-label"><?php echo $uk ? 'Розмір пакета' : 'Batch Size'; ?></label>
          <input class="form-control" name="batch_size" type="number" value="<?php echo $esc((int) ($this->settings['batch_size'] ?? 150)); ?>">
        </div>
        <div class="col-md-6">
          <label class="form-label"><?php echo $uk ? 'Розширення' : 'Extensions'; ?></label>
          <input class="form-control" name="extensions" value="<?php echo $esc($this->settings['extensions'] ?? ''); ?>">
        </div>
        <div class="col-md-6">
          <label class="form-label"><?php echo $uk ? 'Виключені відносні теки' : 'Excluded Relative Directories'; ?></label>
          <input class="form-control" name="exclude_dirs" value="<?php echo $esc($this->settings['exclude_dirs'] ?? ''); ?>">
        </div>
        <div class="col-md-3">
          <label class="form-label"><?php echo $uk ? 'Додатковий email сповіщень' : 'Extra Alert Email'; ?></label>
          <input class="form-control" name="email" type="email" value="<?php echo $esc($this->settings['email'] ?? ''); ?>">
        </div>
        <div class="col-md-3">
          <label class="form-label"><?php echo $uk ? 'Розклад аудиту' : 'Audit Schedule'; ?></label>
          <select class="form-select" name="schedule">
            <?php foreach (['off' => ($uk ? 'Вимкнено' : 'Off'), 'daily' => ($uk ? 'Щодня' : 'Daily'), 'weekly' => ($uk ? 'Щотижня' : 'Weekly')] as $val => $lbl): ?>
              <option value="<?php echo $val; ?>" <?php echo $currentSchedule === $val ? 'selected' : ''; ?>><?php echo $esc($lbl); ?></option>
            <?php endforeach; ?>
          </select>
        </div>
        <div class="col-12 d-flex flex-wrap gap-4">
          <label class="form-check-label">
            <input class="form-check-input me-1" type="checkbox" name="firewall" value="1" <?php echo !empty($this->settings['firewall']) ? 'checked' : ''; ?>>
            <?php echo $uk ? 'Увімкнути файрвол' : 'Enable firewall'; ?>
          </label>
          <label class="form-check-label">
            <input class="form-check-input me-1" type="checkbox" name="email_alerts" value="1" <?php echo !empty($this->settings['email_alerts']) ? 'checked' : ''; ?>>
            <?php echo $uk ? 'Листи при загрозах (тротлінг 15 хв)' : 'Threat emails (15 min throttle)'; ?>
          </label>
          <label class="form-check-label">
            <input class="form-check-input me-1" type="checkbox" name="notify_super_admins" value="1" <?php echo !empty($this->settings['notify_super_admins']) ? 'checked' : ''; ?>>
            <?php echo $uk ? 'Автоматично сповіщати всіх активних Super Users' : 'Auto-notify all active Super Users'; ?>
          </label>
        </div>
        <div class="col-12 d-flex flex-wrap gap-2">
          <button class="btn btn-primary" type="submit"><?php echo $esc($t('btn_save')); ?></button>
          <button class="btn btn-outline-secondary" type="button" id="uabg-test-email"><?php echo $esc($t('btn_test_email')); ?></button>
        </div>
      </form>

      <hr>
      <h3 class="h5"><?php echo $uk ? 'Правила Nginx' : 'Nginx Security Rules'; ?></h3>
      <pre class="bg-dark text-light rounded p-3 small">location ^~ /administrator/cache/com_uabackdoor/ { deny all; return 403; }
location ~* ^/(images|media|tmp|cache)/.*\.(?:php[0-9]*|phtml|phar|pht|phps|inc|ini)$ { deny all; return 403; }
add_header X-Content-Type-Options "nosniff" always;</pre>
    </section>

    <section class="tab-pane" id="uabg-status" role="tabpanel">
      <p>Joomla: <strong><?php echo $esc($this->status['joomla'] ?? ''); ?></strong> · PHP: <strong><?php echo $esc($this->status['php'] ?? ''); ?></strong> · <?php echo $uk ? 'Версія:' : 'Version:'; ?> <strong><?php echo $esc(Updater::CURRENT_VERSION); ?></strong></p>
      <p><?php echo $uk ? 'Мова інтерфейсу:' : 'Active language:'; ?> <strong><?php echo $uk ? 'Українська (uk)' : 'English (en)'; ?></strong></p>
      <p><?php echo $uk ? 'Доступність запису в administrator/cache:' : 'Writable administrator/cache:'; ?> <strong><?php echo !empty($this->status['writable']) ? ($uk ? 'Так' : 'Yes') : ($uk ? 'Ні' : 'No'); ?></strong></p>
      <p><?php echo $uk ? 'Отримувачі сповіщень:' : 'Alert recipients:'; ?> <code><?php echo $esc($recipients ? implode(', ', $recipients) : '-'); ?></code></p>
    </section>
  </div>
</div>

<script>
(() => {
  // Independent vanilla JS tab switcher (works even if Bootstrap JS is unavailable)
  const tabButtons = document.querySelectorAll('[data-uabg-tab]');
  const tabPanes = document.querySelectorAll('.uabg-tabs .tab-pane');
  const STORAGE_KEY = 'uabg_active_tab';

  function activateTab(selector) {
    if (!selector) return;
    tabButtons.forEach((btn) => {
      const isMatch = btn.getAttribute('data-uabg-tab') === selector;
      btn.classList.toggle('active', isMatch);
      btn.setAttribute('aria-selected', isMatch ? 'true' : 'false');
    });
    tabPanes.forEach((pane) => {
      const isMatch = '#' + pane.id === selector;
      pane.classList.toggle('active', isMatch);
      pane.classList.toggle('show', isMatch);
    });
    try {
      sessionStorage.setItem(STORAGE_KEY, selector);
    } catch (e) {}
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      activateTab(btn.getAttribute('data-uabg-tab'));
    });
  });

  try {
    const saved = sessionStorage.getItem(STORAGE_KEY);
    if (saved && document.querySelector(saved)) {
      activateTab(saved);
    }
  } catch (e) {}

  const token = <?php echo json_encode($token); ?>;
  const notice = document.getElementById('uabg-notice');

  function showNotice(msg, isError = false) {
    if (!notice) return;
    notice.textContent = msg;
    notice.className = isError ? 'small text-danger fw-semibold' : 'small text-success fw-semibold';
  }

  async function api(task, data = {}) {
    const body = new URLSearchParams(Object.assign({ option: 'com_uabackdoor', task: 'display.' + task, [token]: '1' }, data));
    const res = await fetch('index.php', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept': 'application/json',
      },
      body,
    });
    const raw = await res.text();
    let json = null;
    try {
      json = JSON.parse(raw);
    } catch (e) {
      throw new Error('HTTP ' + res.status + ': ' + raw.replace(/<[^>]*>/g, ' ').trim().slice(0, 180));
    }
    if (!res.ok || json.success === false) {
      const msg = json.message || (typeof json.data === 'string' ? json.data : '') || 'Помилка запиту';
      throw new Error(msg);
    }
    return json.data;
  }

  const statusText = document.getElementById('uabg-status-text');
  const bar = document.getElementById('uabg-progress');

  async function runBatch() {
    try {
      const x = await api('scanBatch');
      const pct = x.total ? Math.round((100 * x.offset) / x.total) : 100;
      if (bar) bar.style.width = pct + '%';
      if (statusText) statusText.textContent = 'Перевірено ' + x.offset + ' / ' + x.total;
      if (x.running) setTimeout(runBatch, 180);
      else location.reload();
    } catch (err) {
      if (statusText) statusText.textContent = 'Зупинено: ' + err.message;
    }
  }

  document.getElementById('uabg-start')?.addEventListener('click', async () => {
    try {
      const x = await api('scanStart');
      if (statusText) statusText.textContent = 'У черзі файлів: ' + x.total;
      runBatch();
    } catch (err) {
      showNotice(err.message, true);
    }
  });

  document.getElementById('uabg-stop')?.addEventListener('click', () => {
    api('scanStop').then(() => showNotice('Сканування зупинено')).catch((e) => showNotice(e.message, true));
  });

  document.querySelectorAll('.uabg-qfile').forEach((btn) => {
    btn.addEventListener('click', () => {
      api('quarantine', { path: btn.dataset.path }).then(() => location.reload()).catch((e) => showNotice(e.message, true));
    });
  });

  document.querySelectorAll('.uabg-restore').forEach((btn) => {
    btn.addEventListener('click', () => {
      api('restore', { id: btn.dataset.id }).then(() => location.reload()).catch((e) => showNotice(e.message, true));
    });
  });

  document.querySelectorAll('.uabg-deleteq').forEach((btn) => {
    btn.addEventListener('click', () => {
      api('deleteQuarantine', { id: btn.dataset.id }).then(() => location.reload()).catch((e) => showNotice(e.message, true));
    });
  });

  document.getElementById('uabg-clearlog')?.addEventListener('click', () => {
    api('clearLog').then(() => location.reload()).catch((e) => showNotice(e.message, true));
  });

  document.getElementById('uabg-settingsform')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = Object.fromEntries(new FormData(form));
    data.firewall = form.firewall.checked ? '1' : '0';
    data.email_alerts = form.email_alerts.checked ? '1' : '0';
    data.notify_super_admins = form.notify_super_admins.checked ? '1' : '0';
    api('saveSettings', data)
      .then(() => showNotice('Налаштування збережено'))
      .catch((err) => showNotice(err.message, true));
  });

  document.getElementById('uabg-test-email')?.addEventListener('click', () => {
    api('testAlertEmail')
      .then((res) => showNotice('Тестовий лист надіслано: ' + (res.recipients || []).join(', ')))
      .catch((err) => showNotice(err.message, true));
  });

  function renderSelfTestReport(res) {
    const sum = document.getElementById('uabg-selftest-summary');
    const list = document.getElementById('uabg-selftest-steps');
    const banner = document.getElementById('uabg-demo-banner');
    if (banner) banner.classList.toggle('d-none', !res.paused_active);
    if (!sum || !list) return;

    const okAll = res.passed_count === res.total_count;
    sum.className = 'mb-3 p-3 rounded border ' + (okAll ? 'bg-success-subtle border-success-subtle' : 'bg-warning-subtle border-warning-subtle');
    sum.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = (<?php echo $uk ? "'Пройдено перевірок: '" : "'Checks passed: '"; ?>) + res.passed_count + ' / ' + res.total_count + ' · ' + (res.duration_ms || 0) + ' ms';
    sum.appendChild(strong);
    if (res.paused_active) {
      const span = document.createElement('span');
      span.className = 'ms-2 small';
      span.textContent = <?php echo json_encode($uk ? '(Демо-пауза 10 хв активна)' : '(10-min demo pause active)'); ?>;
      sum.appendChild(span);
    }

    list.textContent = '';
    (res.steps || []).forEach((s) => {
      const card = document.createElement('div');
      card.className = 'uabg-step-card p-2 px-3 rounded border ' + (s.ok ? 'is-ok' : 'is-fail');
      const head = document.createElement('div');
      head.className = 'd-flex justify-content-between align-items-center';
      const title = document.createElement('strong');
      title.className = 'small';
      title.textContent = (s.ok ? '✓ ' : '✕ ') + (s.label || s.id || '');
      const ms = document.createElement('span');
      ms.className = 'small text-muted font-monospace';
      ms.textContent = (s.duration_ms || 0) + ' ms';
      head.appendChild(title);
      head.appendChild(ms);
      card.appendChild(head);

      if (s.detail) {
        const det = document.createElement('div');
        det.className = 'small text-secondary mt-1';
        det.textContent = s.detail;
        card.appendChild(det);
      }
      if (!s.ok && s.fix_hint) {
        const hint = document.createElement('div');
        hint.className = 'small text-danger mt-1 fw-semibold';
        hint.textContent = s.fix_hint;
        card.appendChild(hint);
      }
      list.appendChild(card);
    });
  }

  document.getElementById('uabg-run-selftest')?.addEventListener('click', async () => {
    const mode = document.getElementById('uabg-selftest-mode').value;
    const runMode = document.getElementById('uabg-selftest-runmode').value;
    const sendEmail = document.getElementById('uabg-selftest-email').checked ? '1' : '0';
    const testWaf = document.getElementById('uabg-selftest-waf').checked ? '1' : '0';
    const btn = document.getElementById('uabg-run-selftest');
    btn.disabled = true;
    try {
      const res = await api('runSelfTest', { mode, run_mode: runMode, send_email: sendEmail, test_waf: testWaf });
      renderSelfTestReport(res);
      showNotice(res.paused_active
        ? <?php echo json_encode($uk ? 'Демо-маркери створено на 10 хв — запустіть сканування!' : 'Demo markers created for 10 min — run a scan!'); ?>
        : (res.cleaned_up
          ? <?php echo json_encode($uk ? 'Самотест виконано, залишків: 0' : 'Self-test complete, 0 leftovers'); ?>
          : <?php echo json_encode($uk ? 'Увага: перевірте залишки маркерів' : 'Warning: check leftover markers'); ?>), !res.cleaned_up && !res.paused_active);
    } catch (err) {
      showNotice(err.message, true);
    } finally {
      btn.disabled = false;
    }
  });

  document.querySelectorAll('.uabg-cleanup-trigger').forEach((btn) => {
    btn.addEventListener('click', () => {
      api('cleanupSelfTest')
        .then((res) => {
          const banner = document.getElementById('uabg-demo-banner');
          if (banner) banner.classList.add('d-none');
          const left = res.leftovers || { files: 0, rows: 0 };
          showNotice((<?php echo json_encode($uk ? 'Прибрано. Залишків: ' : 'Cleaned. Leftovers: '); ?>) + 'files=' + left.files + ', rows=' + left.rows);
        })
        .catch((err) => showNotice(err.message, true));
    });
  });

  document.getElementById('uabg-check-update')?.addEventListener('click', () => {
    api('checkUpdate', { force: '1' })
      .then((res) => {
        const latestEl = document.getElementById('uabg-upd-latest');
        const msgEl = document.getElementById('uabg-upd-msg');
        const linkEl = document.getElementById('uabg-upd-link');
        if (latestEl) latestEl.textContent = 'v' + (res.latest || '2.1.0');
        if (msgEl) msgEl.textContent = res.has_update
          ? <?php echo json_encode($t('update_available')); ?>
          : <?php echo json_encode($t('update_latest')); ?>;
        if (linkEl && res.has_update && res.download_url) {
          linkEl.href = res.download_url;
          linkEl.classList.remove('d-none');
        }
        showNotice(res.has_update ? ('GitHub: v' + res.latest) : <?php echo json_encode($t('update_latest')); ?>);
      })
      .catch((err) => showNotice(err.message, true));
  });

  document.getElementById('uabg-check-license')?.addEventListener('click', () => {
    api('checkLicense')
      .then((res) => {
        const st = document.getElementById('uabg-pro-state');
        const valid = !!(res.license && res.license.valid);
        if (st) {
          st.textContent = valid ? <?php echo json_encode($t('pro_active')); ?> : <?php echo json_encode($t('pro_free')); ?>;
          st.className = valid ? 'text-success' : 'text-secondary';
        }
        showNotice(valid ? <?php echo json_encode($t('pro_active')); ?> : <?php echo json_encode($t('pro_free')); ?>);
      })
      .catch((err) => showNotice(err.message, true));
  });

  document.getElementById('uabg-privat-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = document.getElementById('uabg-privat-result');
    const data = Object.fromEntries(new FormData(e.currentTarget));
    try {
      const res = await api('privatRequest', data);
      if (out) {
        out.textContent = '';
        if (res.payment_url && String(res.payment_url).startsWith('https://')) {
          const a = document.createElement('a');
          a.href = res.payment_url;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.textContent = <?php echo json_encode($t('btn_buy_privat')); ?>;
          out.appendChild(a);
        } else {
          out.textContent = res.message || 'OK';
        }
      }
    } catch (err) {
      if (out) out.textContent = err.message;
    }
  });

  if (<?php echo !empty($this->state['running']) ? 'true' : 'false'; ?>) {
    runBatch();
  }
})();
</script>

<?php if (!empty($this->projectAdHtml)): ?>
<div class="container-fluid mt-4 mb-3">
  <div class="card border-secondary-subtle">
    <div class="card-body py-3">
      <div class="small text-muted mb-2"><?php echo I18n::isUk() ? 'Реклама від UA Project Manager' : 'Advertisement from UA Project Manager'; ?></div>
      <?php echo $this->projectAdHtml; ?>
    </div>
  </div>
</div>
<?php endif; ?>
