# Security Audit: Configuration Storage and Installer

**Audit Date:** 2024  
**Scope:** Configuration storage in `bl-content`, installer behavior, environment variables, and file permissions  
**Bludit Version:** 3.16.2

---

## Executive Summary

This security audit examined Bludit's configuration storage, installation process, and default security settings. Multiple vulnerabilities and misconfigurations were identified that could lead to information disclosure, weak authentication, and unauthorized access to sensitive data.

**Risk Level:** HIGH

---

## Critical Findings

### 1. DEBUG_MODE Enabled by Default (CRITICAL)

**Location:** `bl-kernel/boot/init.php` line 10

**Issue:**
```php
define('DEBUG_MODE', TRUE);
```

Debug mode is enabled by default in production code, exposing detailed error messages and stack traces that could aid attackers in reconnaissance.

**Risk:** Information Disclosure, Reconnaissance
**CVSS:** 7.5 (High)

**Recommendation:**
- Change default to `FALSE`
- Only enable during development
- Add prominent documentation warning

---

### 2. Weak Password Hashing Algorithm (CRITICAL)

**Location:** `install.php` line 413-414

**Issue:**
```php
$salt = uniqid();
$passwordHash = sha1($adminPassword . $salt);
```

- SHA-1 is cryptographically broken and deprecated
- `uniqid()` generates predictable salts based on microsecond time
- No key stretching or work factor

**Risk:** Authentication Bypass, Credential Theft
**CVSS:** 8.1 (High)

**Recommendation:**
- Migrate to `password_hash()` with bcrypt/argon2
- Use `random_bytes()` for salt generation
- Implement proper password hashing:
```php
$passwordHash = password_hash($adminPassword, PASSWORD_BCRYPT, ['cost' => 12]);
```

---

### 3. Weak Token Generation (HIGH)

**Location:** `install.php` line 415

**Issue:**
```php
$tokenAuth = md5(uniqid() . time() . DOMAIN);
```

- MD5 is cryptographically weak
- `uniqid()` and `time()` are predictable
- Tokens could be brute-forced or predicted

**Risk:** Session Hijacking, Authentication Bypass
**CVSS:** 7.5 (High)

**Recommendation:**
```php
$tokenAuth = bin2hex(random_bytes(32));
```

---

### 4. Insecure Demo Installation Mode (HIGH)

**Location:** `install.php` line 585-588

**Issue:**
```php
if (isset($_GET['demo'])) {
    install('demo123', 'UTC');
    redirect(HTML_PATH_ROOT);
}
```

- Demo mode accessible via simple GET request
- Uses weak hardcoded password 'demo123'
- No rate limiting or CSRF protection
- Could allow attackers to reinstall site

**Risk:** Complete System Compromise
**CVSS:** 9.1 (Critical)

**Recommendation:**
- Remove demo mode from production code
- Move to separate demo installation script
- Require authentication token for demo installation

---

### 5. Insufficient Web Access Protection (HIGH)

**Location:** `.htaccess` line 12

**Issue:**
- Protection relies solely on Apache/LiteSpeed mod_rewrite
- No nginx, IIS, or other web server configurations provided
- No fallback protection if `.htaccess` is disabled or deleted
- Database files only protected by PHP header that requires PHP execution

**Risk:** Database Exposure, Information Disclosure
**CVSS:** 7.5 (High)

**Recommendation:**
- Add `.htaccess` files to each sensitive directory
- Provide nginx configuration example
- Add `web.config` for IIS
- Implement additional file-level protections

---

## High-Priority Findings

### 6. Hardcoded Admin Username

**Location:** `install.php` line 655

**Issue:**
- Admin username always set to "admin"
- Username field is disabled in installer form
- Makes brute-force attacks easier

**Risk:** Reduced Security Through Predictability
**CVSS:** 5.3 (Medium)

**Recommendation:**
- Allow custom admin username during installation
- Enforce username complexity requirements

---

### 7. Weak Password Policy

**Location:** `install.php` line 592

**Issue:**
```php
if (Text::length($_POST['password']) < 6) {
```

Minimum password length of only 6 characters is insufficient.

**Risk:** Weak Authentication
**CVSS:** 5.3 (Medium)

**Recommendation:**
- Increase minimum to 12 characters
- Enforce password complexity (uppercase, lowercase, numbers, symbols)
- Implement password strength meter

---

### 8. No CSRF Protection in Installer

**Location:** `install.php` lines 591-599

**Issue:**
- Installation form accepts POST without CSRF token
- Attacker could force installation via CSRF

**Risk:** Cross-Site Request Forgery
**CVSS:** 6.5 (Medium)

**Recommendation:**
- Add CSRF token to installation form
- Validate token before processing

---

### 9. No Installation Lock Mechanism

**Location:** `install.php` line 194-197

**Issue:**
```php
function alreadyInstalled() {
    return file_exists(PATH_DATABASES . 'site.php');
}
```

- Only checks for single file existence
- Attacker could delete file and reinstall
- No secondary lock or verification

**Risk:** Unauthorized Reinstallation
**CVSS:** 6.1 (Medium)

**Recommendation:**
- Create `.installed` lock file with timestamp
- Add secondary verification checks
- Require manual unlock procedure

---

### 10. Insecure File Download Function

**Location:** `bl-kernel/functions.php` lines 947-960

**Issue:**
```php
function downloadRestrictedFile($file) {
    if (is_file($file)) {
        header('Content-Disposition: attachment; filename="' . basename($file) . '"');
        readfile($file);
    }
}
```

- No path traversal validation on `$file` parameter
- No authentication check within function
- Relies on caller to sanitize input
- Filename not sanitized for header injection

**Risk:** Path Traversal, Information Disclosure
**CVSS:** 7.5 (High)

**Recommendation:**
- Add strict path validation
- Verify file is within allowed directories
- Sanitize filename for header safety
- Require authentication within function

---

## Medium-Priority Findings

### 11. Overly Permissive File Permissions

**Location:** Multiple files

**Issue:**
- `DIR_PERMISSIONS` set to 0755 (world-readable)
- Uploaded files set to 0644 (world-readable)
- May be too permissive in shared hosting

**Risk:** Information Disclosure in Shared Hosting
**CVSS:** 4.3 (Medium)

**Recommendation:**
- Consider 0750 for directories, 0640 for files
- Make configurable based on environment
- Document recommended permissions for different hosting types

---

### 12. Insufficient chmod Error Handling

**Location:** Multiple upload handlers

**Issue:**
```php
chmod($image, 0644);
```

- No verification that chmod succeeded
- Continues execution even if permissions fail

**Risk:** Incorrect File Permissions
**CVSS:** 3.9 (Low)

**Recommendation:**
```php
if (!chmod($image, 0644)) {
    Log::set('Failed to set permissions on: ' . $image, LOG_TYPE_ERROR);
}
```

---

### 13. Missing Subdirectory .htaccess Files

**Location:** Installation process

**Issue:**
- Only creates root `.htaccess`
- No defense-in-depth protections in subdirectories
- If main `.htaccess` fails, all data exposed

**Risk:** Configuration Exposure
**CVSS:** 5.3 (Medium)

**Recommendation:**
Create `.htaccess` in each sensitive directory:

**For `bl-content/databases/.htaccess`:**
```apache
Order deny,allow
Deny from all
```

**For `bl-content/tmp/.htaccess`:**
```apache
Order deny,allow
Deny from all
```

**For `bl-content/workspaces/.htaccess`:**
```apache
Order deny,allow
Deny from all
```

---

### 14. No Web Server Configuration Validation

**Location:** `install.php` lines 236-243

**Issue:**
- Checks for mod_rewrite only if `apache_get_modules()` exists
- Doesn't validate if `.htaccess` rules are actually being enforced
- No nginx or IIS detection

**Risk:** Misconfiguration Leading to Exposure
**CVSS:** 6.5 (Medium)

**Recommendation:**
- Add test endpoint that should be blocked
- Verify protection is working during installation
- Provide clear warnings if protection fails

---

## Low-Priority Findings

### 15. Debug File in Web-Accessible Location

**Location:** `bl-kernel/boot/init.php` line 62

**Issue:**
```php
define('DEBUG_FILE', PATH_CONTENT . 'debug.txt');
```

Debug log stored in potentially web-accessible location.

**Risk:** Information Disclosure
**CVSS:** 3.7 (Low)

**Recommendation:**
- Store debug logs outside web root
- Or add `.htaccess` protection
- Rotate and limit debug log size

---

### 16. Installer Doesn't Self-Delete

**Issue:**
- `install.php` remains accessible after installation
- Could reveal system information
- Could be used for reconnaissance

**Risk:** Information Disclosure
**CVSS:** 3.1 (Low)

**Recommendation:**
- Delete or rename installer after completion
- Or add check that requires manual deletion
- Display warning if installer still exists

---

## Additional Web Server Configurations

### Nginx Configuration

Create `bl-content.conf`:
```nginx
# Deny access to database directories
location ~ ^/bl-content/(databases|workspaces|pages|tmp)/ {
    deny all;
    return 404;
}

# Deny access to .htaccess and other hidden files
location ~ /\. {
    deny all;
    return 404;
}

# Deny access to PHP files in uploads
location ~* ^/bl-content/uploads/.*\.php$ {
    deny all;
    return 404;
}
```

### IIS Configuration

Create `bl-content/web.config`:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <system.webServer>
        <security>
            <requestFiltering>
                <hiddenSegments>
                    <add segment="databases" />
                    <add segment="workspaces" />
                    <add segment="pages" />
                    <add segment="tmp" />
                </hiddenSegments>
            </requestFiltering>
        </security>
    </system.webServer>
</configuration>
```

---

## Post-Installation Hardening Checklist

### Immediate Actions (Post-Install)

- [ ] **Delete `install.php`** or move outside web root
- [ ] **Change DEBUG_MODE to FALSE** in `bl-kernel/boot/init.php`
- [ ] **Verify `.htaccess` is being respected** by testing access to database files
- [ ] **Change admin password** to strong password (16+ characters)
- [ ] **Set restrictive file permissions** on configuration files (0640)
- [ ] **Review and configure security.php** brute-force protection settings
- [ ] **Disable directory listing** in web server configuration
- [ ] **Configure web application firewall** (ModSecurity/similar)

### Server-Level Hardening

- [ ] **Disable PHP execution in upload directories**
- [ ] **Enable HTTPS/TLS** with strong cipher suites
- [ ] **Implement rate limiting** on authentication endpoints
- [ ] **Configure security headers** (CSP, X-Frame-Options, HSTS)
- [ ] **Regularly update PHP version** and extensions
- [ ] **Enable and monitor error logs** outside web root
- [ ] **Implement backup strategy** with encryption
- [ ] **Configure file integrity monitoring**

### Application-Level Hardening

- [ ] **Change default admin username** (via database edit)
- [ ] **Enable two-factor authentication** (if plugin available)
- [ ] **Review and disable unused plugins**
- [ ] **Audit user accounts** and remove defaults
- [ ] **Configure automatic updates** for security patches
- [ ] **Set up security monitoring/alerts**
- [ ] **Review syslog regularly** for suspicious activity
- [ ] **Implement content security policy**

### Shared Hosting Considerations

- [ ] **Use 0750/0640 permissions** instead of 0755/0644
- [ ] **Store databases outside web root** if possible
- [ ] **Use open_basedir restrictions**
- [ ] **Disable dangerous PHP functions** (eval, exec, system)
- [ ] **Enable PHP's disable_functions directive**
- [ ] **Use dedicated database user** with minimal privileges

---

## Recommended Code Changes

### Priority 1: Critical Security Fixes

#### Fix 1: Secure DEBUG_MODE Default
**File:** `bl-kernel/boot/init.php`
**Lines:** 9-11
```php
// Change to TRUE for debugging
// WARNING: Never enable DEBUG_MODE in production!
define('DEBUG_MODE', FALSE);
```

#### Fix 2: Use Modern Password Hashing
**File:** `install.php`
**Lines:** 413-415
```php
// Generate secure random token
$tokenAuth = bin2hex(random_bytes(32));

// Use modern password hashing
$passwordHash = password_hash($adminPassword, PASSWORD_BCRYPT, ['cost' => 12]);
// Note: Remove $salt generation as password_hash handles it internally
```

**File:** `bl-kernel/users.class.php` (for verification)
Update login verification to use:
```php
if (password_verify($providedPassword, $storedHash)) {
    // Password is correct
}
```

#### Fix 3: Remove Insecure Demo Mode
**File:** `install.php`
**Lines:** 584-588
```php
// Demo installation removed for security
// Use a separate demo.bludit.com installation for demos
```

#### Fix 4: Strengthen Password Requirements
**File:** `install.php`
**Lines:** 592-595
```php
if (Text::length($_POST['password']) < 12) {
    $errorText = $L->g('Password must be at least 12 characters long');
    error_log('[ERROR] ' . $errorText, 0);
} elseif (!preg_match('/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/', $_POST['password'])) {
    $errorText = 'Password must contain uppercase, lowercase, number, and special character';
    error_log('[ERROR] ' . $errorText, 0);
}
```

#### Fix 5: Add CSRF Protection to Installer
**File:** `install.php`
**Lines:** Add after line 160
```php
// Generate CSRF token for installer
session_start();
if (!isset($_SESSION['installer_token'])) {
    $_SESSION['installer_token'] = bin2hex(random_bytes(32));
}
```

**Lines:** 591-599 (form validation)
```php
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['installer_token']) {
        $errorText = 'Invalid CSRF token';
        error_log('[ERROR] ' . $errorText, 0);
        exit($errorText);
    }
    
    if (Text::length($_POST['password']) < 12) {
        // ... existing validation
    }
}
```

**Lines:** Add to form (around line 652)
```php
<input type="hidden" name="csrf_token" value="<?php echo $_SESSION['installer_token']; ?>">
```

#### Fix 6: Secure downloadRestrictedFile Function
**File:** `bl-kernel/functions.php`
**Lines:** 947-960
```php
function downloadRestrictedFile($file) {
    global $login;
    
    // Require authentication
    if (!$login->isLogged()) {
        Log::set('Unauthorized download attempt: ' . $file, LOG_TYPE_WARN);
        return false;
    }
    
    // Resolve to absolute path and validate
    $file = realpath($file);
    if ($file === false) {
        Log::set('Invalid file path in downloadRestrictedFile', LOG_TYPE_ERROR);
        return false;
    }
    
    // Ensure file is within allowed paths
    $allowedPaths = [
        realpath(PATH_CONTENT),
        realpath(PATH_WORKSPACES),
        realpath(PATH_TMP)
    ];
    
    $isAllowed = false;
    foreach ($allowedPaths as $allowedPath) {
        if (strpos($file, $allowedPath) === 0) {
            $isAllowed = true;
            break;
        }
    }
    
    if (!$isAllowed) {
        Log::set('Path traversal attempt detected: ' . $file, LOG_TYPE_ERROR);
        return false;
    }
    
    if (is_file($file)) {
        // Sanitize filename for header
        $filename = basename($file);
        $filename = preg_replace('/[^a-zA-Z0-9._-]/', '_', $filename);
        
        header('Content-Description: File Transfer');
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Expires: 0');
        header('Cache-Control: must-revalidate');
        header('Pragma: public');
        header('Content-Length: ' . filesize($file));
        
        readfile($file);
        exit(0);
    }
    
    return false;
}
```

#### Fix 7: Add Subdirectory .htaccess Files
**File:** `install.php`
**Lines:** Add after line 255 (in checkSystem function)
```php
// Create .htaccess in sensitive subdirectories for defense in depth
$htaccessDeny = "Order deny,allow\nDeny from all";
$sensitiveDirs = [
    PATH_DATABASES,
    PATH_WORKSPACES,
    PATH_PAGES,
    PATH_TMP
];

foreach ($sensitiveDirs as $dir) {
    if (!file_exists($dir)) {
        @mkdir($dir, DIR_PERMISSIONS, true);
    }
    @file_put_contents($dir . '.htaccess', $htaccessDeny);
}
```

#### Fix 8: Add Installation Lock
**File:** `install.php`
**Lines:** Replace alreadyInstalled() function (around line 194)
```php
function alreadyInstalled() {
    $siteExists = file_exists(PATH_DATABASES . 'site.php');
    $lockExists = file_exists(PATH_CONTENT . '.installed.lock');
    return $siteExists || $lockExists;
}
```

**Lines:** Add at end of install() function (around line 561)
```php
// Create installation lock file
$lockData = [
    'installed_at' => date(DB_DATE_FORMAT),
    'version' => BLUDIT_VERSION,
    'locked' => true
];
file_put_contents(PATH_CONTENT . '.installed.lock', json_encode($lockData, JSON_PRETTY_PRINT), LOCK_EX);
```

---

## Environment-Specific Security Recommendations

### Production Environment
- DEBUG_MODE: FALSE
- File permissions: 0750/0640
- Error logging: To file outside web root
- HTTPS: Required with HSTS
- Automated security updates: Enabled

### Development Environment
- DEBUG_MODE: TRUE (acceptable)
- File permissions: 0755/0644 (acceptable)
- Error display: Enabled (local only)
- Test data only (no production data)

### Shared Hosting
- Most restrictive permissions possible
- Consider storing databases outside web root
- Enable all available security features
- Regular security audits
- Monitor for suspicious file changes

---

## Testing Recommendations

### Security Testing Checklist

1. **Direct Database Access Test**
   - Attempt to access `http://site.com/bl-content/databases/site.php`
   - Should return 404 or 403
   - Verify on Apache, nginx, and IIS

2. **Path Traversal Test**
   - Test all file upload endpoints
   - Attempt `../../../etc/passwd` in filenames
   - Verify path sanitization

3. **Authentication Bypass Test**
   - Test demo mode access
   - Verify installer protection
   - Test session handling

4. **Brute Force Protection Test**
   - Verify security.php settings are enforced
   - Test rate limiting on login
   - Verify IP blocking functionality

5. **CSRF Protection Test**
   - Test all forms without CSRF tokens
   - Verify token validation

---

## Compliance Considerations

### OWASP Top 10 2021

- **A01:2021 – Broken Access Control**: Addressed by download function fixes and path validation
- **A02:2021 – Cryptographic Failures**: Addressed by password hashing improvements
- **A03:2021 – Injection**: Partially addressed by path traversal protections
- **A04:2021 – Insecure Design**: Addressed by removing demo mode and adding CSRF
- **A05:2021 – Security Misconfiguration**: Addressed by DEBUG_MODE fix and hardening checklist
- **A07:2021 – Identification and Authentication Failures**: Addressed by password policy and hashing

### GDPR Considerations

- Ensure database backups are encrypted
- Implement data retention policies
- Document security measures
- Ensure right to erasure capabilities

---

## Monitoring and Maintenance

### Regular Security Tasks

**Daily:**
- Monitor error logs for suspicious activity
- Review authentication failures

**Weekly:**
- Check for Bludit security updates
- Review syslog entries
- Audit user accounts

**Monthly:**
- Full security audit
- Verify file permissions
- Test backup restoration
- Review and rotate credentials

**Quarterly:**
- Penetration testing
- Update security documentation
- Review and update security policies

---

## References

- OWASP Top 10 2021: https://owasp.org/Top10/
- PHP password_hash(): https://www.php.net/manual/en/function.password-hash.php
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- CWE-327: Use of a Broken or Risky Cryptographic Algorithm
- CWE-352: Cross-Site Request Forgery (CSRF)
- CWE-22: Improper Limitation of a Pathname to a Restricted Directory

---

## Conclusion

This audit identified multiple critical and high-severity vulnerabilities in Bludit's configuration storage and installation process. The most critical issues are:

1. **DEBUG_MODE enabled by default** (exposing sensitive information)
2. **Weak cryptographic algorithms** (SHA-1 for passwords, MD5 for tokens)
3. **Insecure demo installation mode** (allowing easy compromise)
4. **Insufficient web access controls** (single point of failure)

Implementing the recommended fixes will significantly improve the security posture of Bludit installations. Priority should be given to Critical and High severity findings, particularly those affecting authentication and access control.

**Estimated Remediation Effort:**
- Critical fixes: 8-16 hours of development + testing
- High-priority fixes: 16-24 hours of development + testing
- Medium/Low fixes: 8-16 hours of development + testing
- Documentation: 8 hours

**Total Estimated Effort:** 40-64 hours

---

**Report Prepared By:** Security Audit Team  
**Distribution:** Development Team, Security Team, System Administrators
