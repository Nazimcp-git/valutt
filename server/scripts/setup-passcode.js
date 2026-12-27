'use strict';

/**
 * Secret Vault — Secure Server-Side Master Passcode Setup & Recovery CLI
 *
 * Usage:
 *   npm run setup-passcode           (initial setup; refuses to overwrite existing owner)
 *   npm run recover-passcode         (owner-controlled reset; revokes ALL active sessions)
 *
 * Never hardcodes a passcode, never logs the passcode, and stores only an Argon2id PHC hash.
 */

const crypto = require('node:crypto');
const readline = require('node:readline');
const { config, validateRuntimeConfig } = require('../config/environment');
const { initDatabase, closeDatabase } = require('../database/database');
const { hashPasscode, validatePasscodePolicy, logSecurityEvent } = require('../services/security');
const { revokeAllUserSessions } = require('../services/sessions');

function promptHidden(label) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      let data = '';
      process.stdin.setEncoding('utf8');
      process.stdin.once('data', (chunk) => {
        data += chunk;
        resolve(data.trim());
      });
      process.stdout.write(label);
      return;
    }

    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: true,
    });
    const stdoutWrite = rl._writeToOutput.bind(rl);
    rl._writeToOutput = (stringToWrite) => {
      if (stringToWrite.includes('\n') || stringToWrite.includes('\r')) {
        stdoutWrite('\n');
      } else if (stringToWrite === label) {
        stdoutWrite(label);
      } else {
        stdoutWrite('*');
      }
    };
    rl.question(label, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

async function main() {
  validateRuntimeConfig();
  const isRecover = process.argv.includes('--recover');
  const db = initDatabase();

  try {
    const existing = db.prepare('SELECT id, username FROM users WHERE username = ?').get(config.adminUsername);
    if (existing && !isRecover) {
      console.error(`[setup] Master passcode is already configured for "${config.adminUsername}".`);
      console.error('[setup] To perform an owner-controlled reset, run: npm run recover-passcode');
      process.exitCode = 1;
      return;
    }

    console.log(isRecover
      ? '=== Secret Vault: Owner-Controlled Passcode Recovery ==='
      : '=== Secret Vault: Initial Master Passcode Setup ===');
    console.log('Policy: Minimum 12 characters. Long passphrases and special characters encouraged.');
    console.log('Input is hidden and will NEVER be logged or stored in plaintext.\n');

    const passcode = await promptHidden('Enter new master passcode: ');
    const confirm = await promptHidden('Confirm new master passcode: ');

    if (passcode !== confirm) {
      console.error('\n[setup] Error: Passcodes do not match.');
      process.exitCode = 1;
      return;
    }

    const policy = validatePasscodePolicy(passcode);
    if (!policy.valid) {
      console.error(`\n[setup] Policy error: ${policy.error}`);
      process.exitCode = 1;
      return;
    }

    console.log('\n[setup] Deriving Argon2id hash (64 MiB, 3 passes)...');
    const passcodeHash = await hashPasscode(passcode);
    const now = Date.now();

    let userId;
    if (existing) {
      userId = existing.id;
      db.prepare('UPDATE users SET passcode_hash = ?, updated_at = ? WHERE id = ?').run(passcodeHash, now, userId);
      revokeAllUserSessions(db, userId);
      db.prepare('DELETE FROM auth_attempts').run();
      logSecurityEvent(db, {
        eventType: 'AUTH_OWNER_RECOVERY_RESET',
        severity: 'critical',
        userId,
        details: { method: 'server_cli', sessionsRevoked: true },
      });
      console.log(`[setup] Master passcode reset for "${config.adminUsername}". All active sessions were revoked.`);
    } else {
      userId = crypto.randomUUID();
      db.prepare(`
        INSERT INTO users (id, username, passcode_hash, created_at, updated_at, last_login_at)
        VALUES (?, ?, ?, ?, ?, NULL)
      `).run(userId, config.adminUsername, passcodeHash, now, now);
      logSecurityEvent(db, {
        eventType: 'AUTH_INITIAL_SETUP',
        severity: 'info',
        userId,
        details: { method: 'server_cli' },
      });
      console.log(`[setup] Master passcode configured successfully for "${config.adminUsername}".`);
    }
  } finally {
    closeDatabase();
  }
}

main().catch((err) => {
  console.error('[setup] Fatal error:', err.message);
  process.exit(1);
});
