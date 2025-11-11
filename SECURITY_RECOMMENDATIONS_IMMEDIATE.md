# Immediate Security Actions Required

## CRITICAL - Deploy Within 24 Hours

### 1. Disable Dangerous Plugins

**Remote Content Plugin** - Complete site takeover risk:
```bash
# Disable by renaming directory
cd bl-plugins
mv remote-content remote-content.DISABLED
```

**HTML Code Plugin** - Stored XSS risk:
```bash
# Disable by renaming directory
cd bl-plugins
mv html-code html-code.DISABLED
```

### 2. Deploy .htaccess Protection

**For Apache servers**, create `.htaccess` files to prevent direct access to sensitive data:

**File: `bl-content/databases/.htaccess`**
```apache
Order deny,allow
Deny from all
```

**File: `bl-content/databases/plugins/.htaccess`**
```apache
Order deny,allow
Deny from all
```

**File: `bl-content/workspaces/.htaccess`**
```apache
Order deny,allow
Deny from all
```

Deploy with:
```bash
cd bl-content
mkdir -p databases databases/plugins workspaces

cat > databases/.htaccess << 'EOF'
Order deny,allow
Deny from all
EOF

cat > databases/plugins/.htaccess << 'EOF'
Order deny,allow
Deny from all
EOF

cat > workspaces/.htaccess << 'EOF'
Order deny,allow
Deny from all
EOF
```

### 3. Nginx Configuration

**For Nginx servers**, add to server block:
```nginx
# Deny access to sensitive directories
location ~ ^/bl-content/(databases|workspaces|tmp) {
    deny all;
    return 404;
}

# Allow only specific file types in uploads
location ~ ^/bl-content/uploads {
    location ~ \.(php|phtml|php3|php4|php5|pl|py|jsp|asp|sh|cgi)$ {
        deny all;
        return 404;
    }
}
```

### 4. Disable Debug Mode

**Edit: `bl-kernel/boot/init.php` line 10**
```php
define('DEBUG_MODE', FALSE);
```

### 5. Review Installed Plugins

Check all installed plugins for suspicious code:
```bash
cd bl-plugins
ls -la

# Look for recently modified files
find . -type f -mtime -7 -name "*.php"

# Search for dangerous functions
grep -r "eval\|exec\|system\|shell_exec\|passthru\|popen" . --include="*.php"
```

### 6. Rotate API Tokens

If API plugin is installed:
1. Go to Admin → Plugins → API
2. Change the token value
3. Update any applications using the API

### 7. Check for Unauthorized Access

Review system logs for:
- Webhook access attempts
- Failed login attempts
- Unusual file modifications

```bash
# Check web server access logs
grep "api/\|/bl-content/databases/" /var/log/apache2/access.log
grep "api/\|/bl-content/databases/" /var/log/nginx/access.log

# Check for recently modified PHP files
find bl-plugins -type f -name "*.php" -mtime -30 -ls
```

### 8. Backup Current State

Before making changes:
```bash
# Full backup
tar czf bludit-backup-$(date +%Y%m%d).tar.gz \
    bl-content/databases \
    bl-content/pages \
    bl-content/uploads

# Verify backup
tar tzf bludit-backup-$(date +%Y%m%d).tar.gz | head
```

## HIGH Priority - Deploy Within 1 Week

### 1. Content Security Policy

Add to theme header (or HTML Code plugin if keeping it):
```html
<meta http-equiv="Content-Security-Policy" 
      content="default-src 'self'; 
               script-src 'self' 'unsafe-inline' 'unsafe-eval'; 
               style-src 'self' 'unsafe-inline'; 
               img-src 'self' data: https:;">
```

Better: Use HTTP headers in `.htaccess`:
```apache
<IfModule mod_headers.c>
    Header set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;"
    Header set X-Content-Type-Options "nosniff"
    Header set X-Frame-Options "SAMEORIGIN"
    Header set X-XSS-Protection "1; mode=block"
</IfModule>
```

### 2. Strengthen Session Security

**Edit: `bl-kernel/helpers/session.class.php`**

Add session regeneration after login and increase security flags.

### 3. Implement Rate Limiting

For Apache with mod_security:
```apache
<Location /admin>
    SecRuleEngine On
    SecRule REQUEST_URI "@streq /admin/login" \
        "phase:2,id:1001,log,deny,status:429,\
        setvar:ip.auth_attempt=+1,expirevar:ip.auth_attempt=60"
</Location>
```

For Nginx with nginx-limit-req:
```nginx
limit_req_zone $binary_remote_addr zone=adminlogin:10m rate=5r/m;

location ~ /admin/login {
    limit_req zone=adminlogin burst=3;
}
```

### 4. File Upload Restrictions

**Edit: `.htaccess` in `bl-content/uploads/`**
```apache
# Prevent PHP execution in uploads directory
<FilesMatch "\.(php|phtml|php3|php4|php5|phps|cgi|pl|exe|asp)$">
    Order allow,deny
    Deny from all
</FilesMatch>

# Allow only safe image types
<FilesMatch "\.(jpg|jpeg|png|gif|svg|webp)$">
    Order allow,deny
    Allow from all
</FilesMatch>
```

### 5. Monitor Plugin Changes

Set up file integrity monitoring:
```bash
# Install AIDE or similar
apt-get install aide

# Configure to monitor plugin directory
echo "/path/to/bludit/bl-plugins R+b+sha256" >> /etc/aide/aide.conf

# Initialize database
aide --init

# Schedule daily checks
echo "0 3 * * * /usr/bin/aide --check | mail -s 'AIDE Report' admin@example.com" | crontab -
```

### 6. Secure File Permissions

Set proper ownership and permissions:
```bash
# Set ownership to web server user
chown -R www-data:www-data /path/to/bludit

# Secure permissions
find /path/to/bludit -type d -exec chmod 755 {} \;
find /path/to/bludit -type f -exec chmod 644 {} \;

# Make bl-kernel read-only
chmod -R 555 /path/to/bludit/bl-kernel

# Protect .htaccess files
find /path/to/bludit -name ".htaccess" -exec chmod 444 {} \;
```

## Testing Checklist

After implementing security measures:

- [ ] Can admin panel be accessed?
- [ ] Can pages be created/edited?
- [ ] Can images be uploaded?
- [ ] Are uploads directory files accessible?
- [ ] Are database files inaccessible via URL?
- [ ] Are plugin workspace files inaccessible via URL?
- [ ] Does site load without errors?
- [ ] Are existing pages displaying correctly?

## Verification Commands

```bash
# Test database protection
curl -I https://yoursite.com/bl-content/databases/site.php
# Should return: 403 Forbidden

# Test plugin database protection
curl -I https://yoursite.com/bl-content/databases/plugins/api/db.php
# Should return: 403 Forbidden

# Test workspace protection
curl -I https://yoursite.com/bl-content/workspaces/
# Should return: 403 Forbidden

# Test uploads are accessible
curl -I https://yoursite.com/bl-content/uploads/test.jpg
# Should return: 200 OK (if file exists)

# Test PHP execution blocked in uploads
echo '<?php phpinfo(); ?>' > /tmp/test.php
curl https://yoursite.com/bl-content/uploads/test.php
# Should return: 403 Forbidden or source code (not execute)
```

## Rollback Plan

If issues occur after implementing changes:

```bash
# Restore from backup
tar xzf bludit-backup-YYYYMMDD.tar.gz

# Re-enable plugin
cd bl-plugins
mv remote-content.DISABLED remote-content

# Remove .htaccess files
find bl-content -name ".htaccess" -delete

# Re-enable debug mode (temporarily)
# Edit bl-kernel/boot/init.php and set DEBUG_MODE to TRUE
```

## Support Resources

- **Bludit Forum**: https://forum.bludit.org
- **GitHub Issues**: https://github.com/bludit/bludit/issues
- **Security Contact**: security@bludit.com (if available)

## Questions?

If you need help implementing these changes:

1. Join Bludit community forums
2. Review official documentation
3. Consult with web hosting provider for server-specific configurations
4. Consider hiring security professional for audit and implementation

---

**Priority**: IMMEDIATE  
**Status**: ACTION REQUIRED  
**Risk Level**: CRITICAL

Implement these changes as soon as possible to protect your Bludit installation from known vulnerabilities.
