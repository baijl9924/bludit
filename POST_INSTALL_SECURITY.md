# Post-Installation Security Hardening Guide

**IMPORTANT:** Complete these steps immediately after installing Bludit to secure your installation.

---

## Critical Actions (Complete Within 1 Hour)

### 1. Disable Debug Mode

**File:** `bl-kernel/boot/init.php`  
**Line:** 10

Change:
```php
define('DEBUG_MODE', TRUE);
```

To:
```php
define('DEBUG_MODE', FALSE);
```

**Verification:**
- Visit your site and trigger an error
- You should NOT see detailed error messages
- Check error logs instead: `bl-content/debug.txt`

---

### 2. Delete or Secure install.php

**Option A: Delete (Recommended)**
```bash
rm /path/to/bludit/install.php
```

**Option B: Move Outside Web Root**
```bash
mv /path/to/bludit/install.php /path/outside/webroot/
```

**Option C: Restrict via .htaccess**
Add to root `.htaccess`:
```apache
<Files "install.php">
    Order allow,deny
    Deny from all
</Files>
```

**Verification:**
- Visit `http://yoursite.com/install.php`
- Should show 404 or 403 error

---

### 3. Change Default Admin Password

**Steps:**
1. Log in to admin panel: `http://yoursite.com/admin`
2. Navigate to: **Manage → Users → admin**
3. Click **Edit profile**
4. Change password to strong password (16+ characters)
5. Use mix of uppercase, lowercase, numbers, symbols

**Password Requirements:**
- Minimum 16 characters
- Include uppercase letters (A-Z)
- Include lowercase letters (a-z)
- Include numbers (0-9)
- Include special characters (!@#$%^&*)
- Avoid dictionary words
- Don't reuse passwords from other sites

**Example Strong Password:**
```
Bx9$mK2#pLq7&nR5!wT8
```

---

### 4. Verify .htaccess Protection

**Test Database Access:**

Try to access these URLs in your browser:
- `http://yoursite.com/bl-content/databases/site.php`
- `http://yoursite.com/bl-content/databases/users.php`
- `http://yoursite.com/bl-content/workspaces/`
- `http://yoursite.com/bl-content/tmp/`

**Expected Result:** 404 Not Found or 403 Forbidden

**If you CAN access these files:**
1. Check if `.htaccess` exists in root directory
2. Verify Apache has `AllowOverride All` in virtual host config
3. Ensure `mod_rewrite` is enabled
4. Check Apache error logs

---

### 5. Set Restrictive File Permissions

**For Linux/Unix Servers:**

```bash
# Navigate to Bludit directory
cd /path/to/bludit

# Set directory permissions
find . -type d -exec chmod 755 {} \;

# Set file permissions
find . -type f -exec chmod 644 {} \;

# Restrict sensitive directories
chmod 750 bl-content/databases/
chmod 750 bl-content/workspaces/
chmod 750 bl-content/pages/
chmod 750 bl-content/tmp/

# Restrict config files
find bl-content/databases/ -type f -exec chmod 640 {} \;

# Make sure web server can write to uploads
chmod 775 bl-content/uploads/
chmod 775 bl-content/tmp/
```

**For Shared Hosting:**
Use your hosting control panel (cPanel, Plesk, etc.) to set:
- Directories: 755 or 750
- Files: 644 or 640
- Uploads directory: 775

---

## Important Actions (Complete Within 24 Hours)

### 6. Review Security Settings

**File:** `bl-content/databases/security.php`

Default settings:
```json
{
  "minutesBlocked": 5,
  "numberFailuresAllowed": 10,
  "blackList": []
}
```

**Recommended settings:**
```json
{
  "minutesBlocked": 30,
  "numberFailuresAllowed": 5,
  "blackList": []
}
```

**To change:**
1. Log in to admin panel
2. Navigate to: **Settings → Advanced → Security**
3. Set:
   - **Minutes blocked:** 30
   - **Number of failures allowed:** 5

---

### 7. Install Defense-in-Depth .htaccess Files

Copy example .htaccess files to active locations:

```bash
cd /path/to/bludit/bl-content

# Copy subdirectory protections
cp databases/.htaccess.example databases/.htaccess
cp workspaces/.htaccess.example workspaces/.htaccess
cp pages/.htaccess.example pages/.htaccess
cp tmp/.htaccess.example tmp/.htaccess
```

**Verify:**
Test access to these URLs again (should be blocked):
- `http://yoursite.com/bl-content/databases/site.php`
- `http://yoursite.com/bl-content/workspaces/`

---

### 8. Configure Security Headers

**For Apache:**

Add to your `.htaccess` file:
```apache
<IfModule mod_headers.c>
    # Prevent clickjacking
    Header always set X-Frame-Options "SAMEORIGIN"
    
    # Prevent MIME sniffing
    Header always set X-Content-Type-Options "nosniff"
    
    # XSS Protection
    Header always set X-XSS-Protection "1; mode=block"
    
    # Referrer Policy
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    
    # Hide PHP version
    Header unset X-Powered-By
    
    # Content Security Policy (adjust as needed)
    Header always set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline';"
</IfModule>
```

**For Nginx:**
Use the provided `nginx.conf.example` configuration.

---

### 9. Enable HTTPS/SSL

**Using Let's Encrypt (Free):**

```bash
# Install Certbot
sudo apt-get update
sudo apt-get install certbot python3-certbot-apache

# Or for Nginx
sudo apt-get install certbot python3-certbot-nginx

# Get certificate
sudo certbot --apache -d yoursite.com -d www.yoursite.com
# Or for Nginx
sudo certbot --nginx -d yoursite.com -d www.yoursite.com
```

**Force HTTPS:**

Add to `.htaccess` (Apache):
```apache
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{HTTPS} off
    RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
</IfModule>
```

**Enable HSTS:**
Add to security headers:
```apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

---

### 10. Disable Directory Listing

**Apache:**
Add to `.htaccess`:
```apache
Options -Indexes
```

**Nginx:**
In server block:
```nginx
autoindex off;
```

**Verify:**
Try accessing: `http://yoursite.com/bl-content/uploads/`
Should show 403 Forbidden, NOT a file listing.

---

## Recommended Actions (Complete Within 1 Week)

### 11. Change Admin Username

The default admin username "admin" is predictable. Change it:

**Method 1: Via Database (Recommended)**

1. Access database file: `bl-content/databases/users.php`
2. Create backup: `cp users.php users.php.backup`
3. Edit file (after PHP header line)
4. Change key from `"admin"` to new username (e.g., `"johndoe"`)
5. Change `"nickname"` value to match
6. Save file

**Important:** After changing, log out and log back in with new username.

---

### 12. Create Additional Admin User

Don't rely on single admin account:

1. Log in to admin panel
2. Navigate to: **Manage → Users**
3. Click **Add a new user**
4. Create user with:
   - Role: Administrator
   - Strong unique password
   - Valid email address

---

### 13. Review and Disable Unused Plugins

1. Navigate to: **Plugins**
2. Review activated plugins
3. Deactivate plugins you don't use
4. Delete plugin folders for unused plugins

**Default plugins to review:**
- **about**: Widget for sidebar bio
- **canonical**: SEO canonical URLs (keep if needed)
- **robots**: Robots.txt generation (keep if needed)
- **tinymce**: Rich text editor (keep if you use it)
- **visits-stats**: Basic analytics (optional)

---

### 14. Configure Backup Strategy

**Option 1: Manual Backups**

Create backup script (`backup-bludit.sh`):
```bash
#!/bin/bash
DATE=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR="/path/to/backups"
BLUDIT_DIR="/path/to/bludit"

# Create backup directory
mkdir -p "$BACKUP_DIR"

# Backup entire bl-content directory
tar -czf "$BACKUP_DIR/bludit-content-$DATE.tar.gz" "$BLUDIT_DIR/bl-content/"

# Keep only last 30 backups
cd "$BACKUP_DIR"
ls -t bludit-content-*.tar.gz | tail -n +31 | xargs rm -f

echo "Backup completed: bludit-content-$DATE.tar.gz"
```

**Make executable and add to cron:**
```bash
chmod +x backup-bludit.sh

# Add to crontab (daily at 2 AM)
crontab -e
# Add line:
0 2 * * * /path/to/backup-bludit.sh
```

**Option 2: Plugin-Based Backups**

Look for Bludit backup plugins in the official plugin repository.

---

### 15. Set Up Monitoring

**File Integrity Monitoring:**

Create checksums of critical files:
```bash
cd /path/to/bludit
find bl-kernel -type f -exec md5sum {} \; > /tmp/bludit-checksums.txt
```

Check weekly for changes:
```bash
md5sum -c /tmp/bludit-checksums.txt
```

**Log Monitoring:**

Monitor these logs regularly:
- `bl-content/debug.txt` - Application logs
- `/var/log/apache2/error.log` - Web server errors
- `/var/log/auth.log` - Authentication attempts

---

### 16. Implement Rate Limiting

**Apache with mod_evasive:**
```bash
sudo apt-get install libapache2-mod-evasive
sudo a2enmod evasive
```

Configure in `/etc/apache2/mods-enabled/evasive.conf`:
```apache
DOSHashTableSize 3097
DOSPageCount 5
DOSSiteCount 50
DOSPageInterval 1
DOSSiteInterval 1
DOSBlockingPeriod 60
```

**Nginx:**
Add to server block:
```nginx
limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;
limit_req zone=one burst=5;
```

---

### 17. Configure PHP Security Settings

Edit `php.ini` (or create `.user.ini` in Bludit root):

```ini
; Disable dangerous functions
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source

; Hide PHP version
expose_php = Off

; Restrict file uploads
file_uploads = On
upload_max_filesize = 10M
max_file_uploads = 5

; Session security
session.cookie_httponly = 1
session.cookie_secure = 1
session.use_strict_mode = 1

; Disable remote file inclusion
allow_url_fopen = Off
allow_url_include = Off

; Restrict file operations
open_basedir = /path/to/bludit:/tmp
```

---

### 18. Set Up Web Application Firewall (WAF)

**Option 1: ModSecurity (Apache)**

```bash
sudo apt-get install libapache2-mod-security2
sudo a2enmod security2

# Install OWASP Core Rule Set
cd /etc/modsecurity
sudo git clone https://github.com/coreruleset/coreruleset
sudo mv coreruleset/crs-setup.conf.example crs-setup.conf
```

**Option 2: Cloudflare (Free)**

1. Sign up at cloudflare.com
2. Add your domain
3. Update nameservers
4. Enable:
   - SSL/TLS (Full or Full Strict)
   - Firewall rules
   - Rate limiting
   - DDoS protection

---

## Verification Checklist

After completing all hardening steps, verify:

- [ ] **DEBUG_MODE is FALSE** (`bl-kernel/boot/init.php`)
- [ ] **install.php deleted or blocked**
- [ ] **Admin password changed** (16+ characters, complex)
- [ ] **Database files NOT accessible** via browser
- [ ] **File permissions set correctly** (755/644 or 750/640)
- [ ] **Security settings configured** (5 failures, 30 min block)
- [ ] **.htaccess files in place** (root + subdirectories)
- [ ] **Security headers enabled** (X-Frame-Options, CSP, etc.)
- [ ] **HTTPS enabled and enforced**
- [ ] **Directory listing disabled**
- [ ] **Admin username changed** (optional but recommended)
- [ ] **Unused plugins disabled**
- [ ] **Backup strategy implemented**
- [ ] **Monitoring configured**
- [ ] **Rate limiting enabled**
- [ ] **PHP security settings applied**
- [ ] **WAF configured** (optional but recommended)

---

## Security Testing

### Test 1: Database Protection
```bash
curl -I http://yoursite.com/bl-content/databases/users.php
# Expected: 404 or 403
```

### Test 2: Directory Listing
```bash
curl http://yoursite.com/bl-content/uploads/
# Expected: 403 or custom error page (NOT file listing)
```

### Test 3: Install.php Blocked
```bash
curl -I http://yoursite.com/install.php
# Expected: 404
```

### Test 4: HTTPS Redirect
```bash
curl -I http://yoursite.com/
# Expected: 301 redirect to https://
```

### Test 5: Security Headers
```bash
curl -I https://yoursite.com/
# Expected: X-Frame-Options, X-Content-Type-Options, etc.
```

---

## Emergency Response Plan

If you suspect a security breach:

1. **Immediately:**
   - Take site offline (maintenance mode)
   - Change all passwords
   - Review access logs

2. **Investigation:**
   - Check `bl-content/databases/syslog.php` for suspicious activity
   - Review web server access/error logs
   - Check for modified files
   - Look for new admin users

3. **Remediation:**
   - Restore from clean backup if compromised
   - Update Bludit to latest version
   - Apply all security patches
   - Review and strengthen security

4. **Post-Incident:**
   - Document what happened
   - Update security procedures
   - Consider penetration testing
   - Implement additional monitoring

---

## Getting Help

**Official Resources:**
- Bludit Documentation: https://docs.bludit.com
- Bludit Forum: https://forum.bludit.com
- Bludit GitHub: https://github.com/bludit/bludit

**Security Resources:**
- OWASP Top 10: https://owasp.org/Top10/
- CMS Security Best Practices: https://www.owasp.org/index.php/CMS_Security

**Professional Help:**
- Consider hiring security professional for audit
- Use services like Sucuri for malware scanning
- Enable security monitoring services

---

## Maintenance Schedule

**Daily:**
- Check for suspicious login attempts
- Monitor error logs

**Weekly:**
- Review syslog entries
- Check file integrity
- Review backup success

**Monthly:**
- Update Bludit and plugins
- Review user accounts
- Test backup restoration
- Review security settings

**Quarterly:**
- Full security audit
- Password rotation
- Update security documentation
- Penetration testing (recommended)

---

**Remember:** Security is an ongoing process, not a one-time task. Stay vigilant and keep your installation updated!
