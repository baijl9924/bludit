# Developer Implementation Guide - Security Hardening

**Branch:** `harden-config-storage`  
**Target:** Bludit 3.16.2+  
**Priority:** HIGH - Contains critical security fixes

---

## Overview

This guide provides step-by-step implementation instructions for developers to apply security fixes identified in the configuration storage audit. All code changes should be thoroughly tested before deployment.

---

## Prerequisites

- [ ] Review `SECURITY_AUDIT_CONFIG_STORAGE.md` for context
- [ ] Have test environment ready
- [ ] Backup production code before applying changes
- [ ] Ensure PHP 5.6+ (PHP 7.4+ recommended)
- [ ] Have access to version control (git)

---

## Critical Fixes (Priority 1)

### Fix 1: Disable DEBUG_MODE by Default

**File:** `bl-kernel/boot/init.php`  
**Line:** 10  
**Risk Level:** CRITICAL (CVSS 7.5)  
**Effort:** 2 minutes

**Current Code:**
```php
// Change to TRUE for debugging
define('DEBUG_MODE', TRUE);
```

**New Code:**
```php
// Change to TRUE for debugging
// WARNING: Never enable DEBUG_MODE in production environments!
define('DEBUG_MODE', FALSE);
```

**Testing:**
1. Trigger an error (access non-existent page)
2. Verify error details are NOT displayed to users
3. Check that errors are logged to `bl-content/debug.txt`

---

### Fix 2: Implement Modern Password Hashing

**File:** `install.php`  
**Lines:** 413-415, 441  
**Risk Level:** CRITICAL (CVSS 8.1)  
**Effort:** 30 minutes

**Current Code:**
```php
$salt = uniqid();
$passwordHash = sha1($adminPassword . $salt);
$tokenAuth = md5(uniqid() . time() . DOMAIN);

$data = array(
    'admin' => array(
        'nickname' => 'Admin',
        'firstName' => $L->get('Administrator'),
        'lastName' => '',
        'role' => 'admin',
        'password' => $passwordHash,
        'salt' => $salt,
        // ...
    )
);
```

**New Code:**
```php
// Use modern password hashing (bcrypt)
// Note: password_hash() generates its own salt internally
$passwordHash = password_hash($adminPassword, PASSWORD_BCRYPT, ['cost' => 12]);

// Use cryptographically secure random token
$tokenAuth = bin2hex(random_bytes(32));

$data = array(
    'admin' => array(
        'nickname' => 'Admin',
        'firstName' => $L->get('Administrator'),
        'lastName' => '',
        'role' => 'admin',
        'password' => $passwordHash,
        'salt' => '',  // Not used with password_hash()
        // ...
    )
);
```

**Additional Changes Required:**

**File:** `bl-kernel/login.class.php`  
**Method:** `verifyUser()` (approximate line 50-80)

**Current Password Verification:**
```php
// Old verification method
$salt = $this->db[$username]['salt'];
$passwordHash = sha1($password . $salt);
if ($passwordHash === $this->db[$username]['password']) {
    // Login successful
}
```

**New Password Verification:**
```php
// Modern password verification
// This also handles legacy SHA-1 passwords for migration
$storedHash = $this->db[$username]['password'];

// Check if it's a new bcrypt hash or old SHA-1
if (password_verify($password, $storedHash)) {
    // New bcrypt password - login successful
    return true;
} else {
    // Try legacy SHA-1 verification for migration
    $salt = $this->db[$username]['salt'];
    $legacyHash = sha1($password . $salt);
    
    if ($legacyHash === $storedHash) {
        // Legacy password correct - upgrade it automatically
        $this->upgradePasswordHash($username, $password);
        return true;
    }
}
return false;
```

**Add Migration Method:**
```php
// Add this method to login.class.php
private function upgradePasswordHash($username, $password) {
    // Upgrade legacy SHA-1 hash to bcrypt
    global $users;
    
    $newHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    
    $args = array(
        'username' => $username,
        'password' => $newHash,
        'salt' => ''  // Clear salt as it's not needed with bcrypt
    );
    
    $users->set($args);
    
    Log::set('Password upgraded to bcrypt for user: ' . $username, LOG_TYPE_INFO);
}
```

**Testing:**
1. Install fresh instance with new code
2. Verify admin password is stored as bcrypt hash (starts with `$2y$`)
3. Test login works correctly
4. For migration: Test that users with old SHA-1 passwords can still log in
5. Verify old passwords are upgraded to bcrypt after successful login

---

### Fix 3: Remove Insecure Demo Mode

**File:** `install.php`  
**Lines:** 584-588  
**Risk Level:** CRITICAL (CVSS 9.1)  
**Effort:** 2 minutes

**Current Code:**
```php
// Install a demo, just call the install.php?demo=true
if (isset($_GET['demo'])) {
    install('demo123', 'UTC');
    redirect(HTML_PATH_ROOT);
}
```

**New Code:**
```php
// Demo installation has been removed for security reasons
// For demo purposes, use the manual installation process with a strong password
```

**Testing:**
1. Access `install.php?demo=true`
2. Verify it does NOT install with demo credentials
3. Verify normal installation still works

---

### Fix 4: Strengthen Password Requirements

**File:** `install.php`  
**Lines:** 592-595  
**Risk Level:** HIGH (CVSS 6.5)  
**Effort:** 15 minutes

**Current Code:**
```php
if (Text::length($_POST['password']) < 6) {
    $errorText = $L->g('password-must-be-at-least-6-characters-long');
    error_log('[ERROR] ' . $errorText, 0);
}
```

**New Code:**
```php
// Enhanced password validation
$password = $_POST['password'];

if (Text::length($password) < 12) {
    $errorText = 'Password must be at least 12 characters long';
    error_log('[ERROR] ' . $errorText, 0);
} elseif (!preg_match('/[A-Z]/', $password)) {
    $errorText = 'Password must contain at least one uppercase letter';
    error_log('[ERROR] ' . $errorText, 0);
} elseif (!preg_match('/[a-z]/', $password)) {
    $errorText = 'Password must contain at least one lowercase letter';
    error_log('[ERROR] ' . $errorText, 0);
} elseif (!preg_match('/[0-9]/', $password)) {
    $errorText = 'Password must contain at least one number';
    error_log('[ERROR] ' . $errorText, 0);
} elseif (!preg_match('/[^A-Za-z0-9]/', $password)) {
    $errorText = 'Password must contain at least one special character';
    error_log('[ERROR] ' . $errorText, 0);
} else {
    install($password, $_POST['timezone']);
    redirect(HTML_PATH_ROOT);
}
```

**Update Language Files:**
Add to `bl-languages/en.json` and other language files:
```json
{
    "password-must-be-at-least-12-characters-long": "Password must be at least 12 characters long",
    "password-must-contain-uppercase": "Password must contain at least one uppercase letter",
    "password-must-contain-lowercase": "Password must contain at least one lowercase letter",
    "password-must-contain-number": "Password must contain at least one number",
    "password-must-contain-special": "Password must contain at least one special character (@, !, #, $, %, etc.)"
}
```

**Update Installer UI:**
**File:** `install.php` (around line 645)

Add password requirements display:
```html
<p><?php echo $L->get('choose-a-password-for-the-user-admin') ?></p>

<div class="alert alert-info">
    <strong>Password Requirements:</strong>
    <ul class="mb-0">
        <li>Minimum 12 characters</li>
        <li>At least one uppercase letter (A-Z)</li>
        <li>At least one lowercase letter (a-z)</li>
        <li>At least one number (0-9)</li>
        <li>At least one special character (@, !, #, $, %, etc.)</li>
    </ul>
</div>
```

**Testing:**
1. Try password: "short" → Should fail (too short)
2. Try password: "lowercase123!" → Should fail (no uppercase)
3. Try password: "UPPERCASE123!" → Should fail (no lowercase)
4. Try password: "PasswordOnly!" → Should fail (no number)
5. Try password: "Password123" → Should fail (no special char)
6. Try password: "P@ssw0rd2024!" → Should succeed ✓

---

### Fix 5: Add CSRF Protection to Installer

**File:** `install.php`  
**Lines:** Add after line 160, modify around 591  
**Risk Level:** HIGH (CVSS 6.5)  
**Effort:** 20 minutes

**Add Session and Token Generation (after line 160):**
```php
// Start session for CSRF protection
if (session_status() == PHP_SESSION_NONE) {
    session_start();
}

// Generate CSRF token for installer
if (!isset($_SESSION['installer_csrf_token'])) {
    $_SESSION['installer_csrf_token'] = bin2hex(random_bytes(32));
}
```

**Update POST Handler (replace lines 591-599):**
```php
// Install by POST method
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || 
        !isset($_SESSION['installer_csrf_token']) ||
        !hash_equals($_SESSION['installer_csrf_token'], $_POST['csrf_token'])) {
        $errorText = 'Invalid security token. Please try again.';
        error_log('[ERROR] CSRF token validation failed', 0);
        // Don't proceed with installation
    } elseif (Text::length($_POST['password']) < 12) {
        // ... existing password validation
    } else {
        install($_POST['password'], $_POST['timezone']);
        
        // Clear CSRF token after successful installation
        unset($_SESSION['installer_csrf_token']);
        
        redirect(HTML_PATH_ROOT);
    }
}
```

**Add Token to Form (around line 652):**
```html
<form id="jsformInstaller" method="post" action="" autocomplete="off">
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['installer_csrf_token']); ?>">
    <input type="hidden" name="timezone" id="jstimezone" value="UTC">
    <!-- ... rest of form -->
</form>
```

**Testing:**
1. Load installer form - verify hidden CSRF field is present
2. Submit form normally - should work
3. Try to submit without CSRF token - should fail
4. Try to submit with incorrect token - should fail
5. Verify token changes after successful install

---

## High-Priority Fixes (Priority 2)

### Fix 6: Create Subdirectory .htaccess Files During Installation

**File:** `install.php`  
**Lines:** Add in install() function around line 316  
**Risk Level:** HIGH (CVSS 6.5)  
**Effort:** 15 minutes

**Add after directory creation (around line 316):**
```php
// ============================================================================
// Create .htaccess files for defense-in-depth protection
// ============================================================================

$htaccessDeny = "# Bludit Directory Protection\nOrder deny,allow\nDeny from all\n\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>";

$protectedDirs = array(
    PATH_DATABASES => 'databases',
    PATH_WORKSPACES => 'workspaces',
    PATH_PAGES => 'pages',
    PATH_TMP => 'tmp'
);

foreach ($protectedDirs as $path => $name) {
    $htaccessFile = $path . '.htaccess';
    if (!file_put_contents($htaccessFile, $htaccessDeny)) {
        $errorText = 'Warning: Could not create .htaccess in ' . $name . ' directory';
        error_log('[WARN] ' . $errorText, 0);
    }
}

// Create bl-content .htaccess with selective permissions
$blContentHtaccess = "# Bludit bl-content Directory Protection\n";
$blContentHtaccess .= "<IfModule mod_rewrite.c>\n";
$blContentHtaccess .= "    RewriteEngine on\n";
$blContentHtaccess .= "    # Allow uploads directory for images only\n";
$blContentHtaccess .= "    RewriteCond %{REQUEST_URI} ^/bl-content/uploads/\n";
$blContentHtaccess .= "    RewriteCond %{REQUEST_URI} \\.(jpg|jpeg|png|gif|svg|webp|ico)$ [NC]\n";
$blContentHtaccess .= "    RewriteRule ^ - [L]\n";
$blContentHtaccess .= "    # Deny everything else in bl-content subdirectories\n";
$blContentHtaccess .= "    RewriteRule ^(databases|workspaces|pages|tmp)/ - [F,L]\n";
$blContentHtaccess .= "</IfModule>\n";
$blContentHtaccess .= "Options -Indexes\n";

file_put_contents(PATH_CONTENT . '.htaccess', $blContentHtaccess);
```

**Testing:**
1. Run fresh installation
2. Verify `.htaccess` files created in:
   - `bl-content/databases/`
   - `bl-content/workspaces/`
   - `bl-content/pages/`
   - `bl-content/tmp/`
   - `bl-content/`
3. Test that accessing these directories returns 403/404

---

### Fix 7: Add Installation Lock Mechanism

**File:** `install.php`  
**Lines:** Modify function alreadyInstalled() around line 194, add lock creation in install() around line 560  
**Risk Level:** MEDIUM (CVSS 6.1)  
**Effort:** 10 minutes

**Update alreadyInstalled() function:**
```php
// Check if Bludit is installed
function alreadyInstalled()
{
    // Check for both site.php and installation lock
    $siteExists = file_exists(PATH_DATABASES . 'site.php');
    $lockExists = file_exists(PATH_CONTENT . '.installed.lock');
    
    return $siteExists || $lockExists;
}
```

**Add at end of install() function (around line 560, before return true):**
```php
// Create installation lock file to prevent reinstallation
$lockData = array(
    'installed_at' => $currentDate,
    'version' => '3.16.2',  // Update this with actual version
    'locked' => true,
    'installer_ip' => $_SERVER['REMOTE_ADDR'],
    'note' => 'Delete this file only if you need to reinstall Bludit. This will erase all data!'
);

$lockContent = "<?php defined('BLUDIT') or die('Bludit CMS.'); ?>" . PHP_EOL;
$lockContent .= json_encode($lockData, JSON_PRETTY_PRINT);

file_put_contents(PATH_CONTENT . '.installed.lock', $lockContent, LOCK_EX);

return true;
```

**Testing:**
1. Complete installation
2. Verify `.installed.lock` file created in `bl-content/`
3. Try to access `install.php` again - should show "already installed"
4. Delete `site.php` - should still show "already installed" (lock works)
5. Delete `.installed.lock` - should allow reinstallation

---

### Fix 8: Secure downloadRestrictedFile Function

**File:** `bl-kernel/functions.php`  
**Lines:** 947-960  
**Risk Level:** HIGH (CVSS 7.5)  
**Effort:** 20 minutes

**Replace entire function:**
```php
function downloadRestrictedFile($file)
{
    global $login;
    
    // Require authentication
    if (!$login->isLogged()) {
        Log::set('Unauthorized download attempt: ' . $file, LOG_TYPE_WARN);
        header('HTTP/1.1 403 Forbidden');
        exit('Access denied');
    }
    
    // Resolve to absolute path to prevent path traversal
    $file = realpath($file);
    if ($file === false) {
        Log::set('Invalid file path in downloadRestrictedFile', LOG_TYPE_ERROR);
        header('HTTP/1.1 404 Not Found');
        exit('File not found');
    }
    
    // Define allowed base paths
    $allowedPaths = array(
        realpath(PATH_CONTENT),
        realpath(PATH_WORKSPACES),
        realpath(PATH_TMP)
    );
    
    // Verify file is within allowed paths
    $isAllowed = false;
    foreach ($allowedPaths as $allowedPath) {
        if ($allowedPath !== false && strpos($file, $allowedPath . DIRECTORY_SEPARATOR) === 0) {
            $isAllowed = true;
            break;
        }
    }
    
    if (!$isAllowed) {
        Log::set('Path traversal attempt detected: ' . $file, LOG_TYPE_ERROR);
        header('HTTP/1.1 403 Forbidden');
        exit('Access denied');
    }
    
    // Verify file exists and is readable
    if (!is_file($file) || !is_readable($file)) {
        Log::set('File not found or not readable: ' . $file, LOG_TYPE_WARN);
        header('HTTP/1.1 404 Not Found');
        exit('File not found');
    }
    
    // Sanitize filename for header (prevent header injection)
    $filename = basename($file);
    $filename = preg_replace('/[^a-zA-Z0-9._-]/', '_', $filename);
    
    // Set secure headers
    header('Content-Description: File Transfer');
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Content-Length: ' . filesize($file));
    header('Expires: 0');
    header('Cache-Control: must-revalidate, post-check=0, pre-check=0');
    header('Pragma: public');
    
    // Clear output buffer to prevent corruption
    if (ob_get_level()) {
        ob_clean();
    }
    
    // Read file and output
    readfile($file);
    exit(0);
}
```

**Testing:**
1. Test authorized download - should work
2. Test without login - should return 403
3. Test path traversal attempt: `../../../etc/passwd` - should return 403
4. Test non-existent file - should return 404
5. Test file outside allowed paths - should return 403
6. Verify filename sanitization works correctly

---

## Testing Strategy

### Unit Tests

Create `tests/SecurityTest.php`:

```php
<?php
class SecurityTest extends PHPUnit\Framework\TestCase
{
    public function testPasswordHashingIsBcrypt()
    {
        $password = 'TestP@ssw0rd123';
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        
        $this->assertStringStartsWith('$2y$', $hash);
        $this->assertTrue(password_verify($password, $hash));
    }
    
    public function testTokenGenerationIsSecure()
    {
        $token1 = bin2hex(random_bytes(32));
        $token2 = bin2hex(random_bytes(32));
        
        $this->assertEquals(64, strlen($token1));
        $this->assertEquals(64, strlen($token2));
        $this->assertNotEquals($token1, $token2);
    }
    
    public function testPasswordRequirements()
    {
        // Should fail
        $this->assertFalse(validatePassword('short'));
        $this->assertFalse(validatePassword('lowercase123!'));
        $this->assertFalse(validatePassword('UPPERCASE123!'));
        
        // Should pass
        $this->assertTrue(validatePassword('P@ssw0rd2024!'));
    }
}
```

### Integration Tests

```bash
#!/bin/bash
# test-security.sh

echo "=== Bludit Security Integration Tests ==="

# Test 1: Database Protection
echo -n "Test 1 - Database Protection: "
RESPONSE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost/bl-content/databases/users.php)
if [ "$RESPONSE" = "404" ] || [ "$RESPONSE" = "403" ]; then
    echo "PASS"
else
    echo "FAIL (got $RESPONSE)"
    exit 1
fi

# Test 2: HTTPS Redirect
echo -n "Test 2 - HTTPS Redirect: "
RESPONSE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost/)
if [ "$RESPONSE" = "301" ] || [ "$RESPONSE" = "302" ]; then
    echo "PASS"
else
    echo "FAIL"
    exit 1
fi

# Test 3: Security Headers
echo -n "Test 3 - Security Headers: "
if curl -s -I https://localhost/ | grep -q "X-Frame-Options"; then
    echo "PASS"
else
    echo "FAIL"
    exit 1
fi

echo "=== All Tests Passed ==="
```

---

## Deployment Checklist

### Pre-Deployment

- [ ] All changes reviewed and tested in dev environment
- [ ] Unit tests passing
- [ ] Integration tests passing
- [ ] Code reviewed by security team
- [ ] Documentation updated
- [ ] Backup of production created

### Deployment Steps

1. [ ] Schedule maintenance window
2. [ ] Create production backup
3. [ ] Deploy code changes
4. [ ] Run database migrations (if any)
5. [ ] Deploy web server configurations
6. [ ] Test critical functionality
7. [ ] Monitor logs for errors
8. [ ] Update documentation

### Post-Deployment

- [ ] Verify all security measures active
- [ ] Run security test suite
- [ ] Monitor application logs
- [ ] Monitor security logs
- [ ] Update security documentation
- [ ] Train staff on new procedures

---

## Rollback Plan

If issues occur after deployment:

```bash
# 1. Stop web server
sudo systemctl stop apache2  # or nginx

# 2. Restore code from backup
cd /var/www/bludit
rsync -av /backup/bludit-pre-security/ .

# 3. Restore database files
cp /backup/bl-content/databases/* bl-content/databases/

# 4. Start web server
sudo systemctl start apache2

# 5. Verify functionality
curl -I https://yoursite.com/
```

---

## Common Issues & Solutions

### Issue 1: Password Login Fails After Upgrade

**Symptom:** Users can't log in after password hashing change

**Solution:** Ensure password migration code is in place:
```php
// In login.class.php
// Must support both old SHA-1 and new bcrypt
if (password_verify($password, $storedHash)) {
    return true;  // New bcrypt
} else {
    // Try legacy SHA-1
    $legacyHash = sha1($password . $salt);
    if ($legacyHash === $storedHash) {
        $this->upgradePasswordHash($username, $password);
        return true;
    }
}
```

### Issue 2: CSRF Token Errors

**Symptom:** "Invalid security token" on form submission

**Solution:** Check session configuration:
```php
// Ensure session starts before token generation
if (session_status() == PHP_SESSION_NONE) {
    session_start();
}
```

### Issue 3: .htaccess Not Working

**Symptom:** Database files still accessible

**Solution:**
1. Verify Apache has `AllowOverride All`
2. Check `mod_rewrite` is enabled
3. Test with `curl -I` to see actual response
4. Check Apache error logs

---

## Performance Considerations

### Password Hashing Cost

```php
// Default cost of 12 provides good security/performance balance
// Adjust based on your server capabilities
$options = ['cost' => 12];  // Takes ~60-100ms on modern hardware
$hash = password_hash($password, PASSWORD_BCRYPT, $options);

// For high-security applications, consider:
// $options = ['cost' => 14];  // Takes ~200-400ms
```

### Random Bytes Performance

```php
// random_bytes() is cryptographically secure but may be slower
// For high-volume operations, consider caching tokens:
if (!isset($_SESSION['auth_token'])) {
    $_SESSION['auth_token'] = bin2hex(random_bytes(32));
}
```

---

## Version Compatibility

### PHP Version Support

| PHP Version | Compatibility | Notes |
|-------------|---------------|-------|
| 5.6 | ⚠️ Partial | password_hash() available, update recommended |
| 7.0 - 7.4 | ✓ Full | All features supported |
| 8.0 - 8.3 | ✓ Full | Recommended for best security |

### Upgrade Recommendations

```bash
# Check current PHP version
php -v

# Recommended: Upgrade to PHP 8.1+
sudo apt-get update
sudo apt-get install php8.1 php8.1-fpm php8.1-gd php8.1-json php8.1-mbstring
```

---

## Final Notes

1. **Test Thoroughly:** Test all changes in development before production
2. **Backup First:** Always backup before applying security patches
3. **Monitor Logs:** Watch logs closely after deployment
4. **User Communication:** Inform users about password requirement changes
5. **Documentation:** Keep security documentation updated

---

**Questions or Issues?**
- Review: `SECURITY_AUDIT_CONFIG_STORAGE.md`
- Check: `POST_INSTALL_SECURITY.md` for operational guidance
- Contact: Development team or security team

**Last Updated:** 2024  
**Version:** 1.0  
**Status:** Ready for Implementation
