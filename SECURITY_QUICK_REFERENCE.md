# Bludit Security Quick Reference Card

**Print this page and keep it handy for quick security checks**

---

## 🚨 Critical Security Checklist

**Complete these IMMEDIATELY after installation (30 minutes):**

| Action | Status | Command/Location |
|--------|--------|------------------|
| Disable DEBUG_MODE | ☐ | Edit `bl-kernel/boot/init.php` line 10, set to FALSE |
| Delete install.php | ☐ | `rm install.php` |
| Change admin password | ☐ | Admin panel → Users → admin |
| Verify DB protection | ☐ | Test: `curl -I http://site.com/bl-content/databases/users.php` |
| Enable HTTPS | ☐ | `certbot --apache -d yoursite.com` |

---

## 🔒 Security Test Commands

### Test 1: Database Protection
```bash
curl -I https://yoursite.com/bl-content/databases/site.php
# Expected: 404 or 403
```

### Test 2: Installer Removed
```bash
curl -I https://yoursite.com/install.php
# Expected: 404
```

### Test 3: Directory Listing Disabled
```bash
curl https://yoursite.com/bl-content/uploads/
# Expected: 403 (not file listing)
```

### Test 4: Security Headers
```bash
curl -I https://yoursite.com/ | grep -i "x-frame\|x-content\|strict-transport"
# Expected: See X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security
```

---

## 📂 Critical File Locations

| File/Directory | Purpose | Protection |
|----------------|---------|------------|
| `bl-content/databases/` | User accounts, config | MUST block web access |
| `bl-content/workspaces/` | Plugin workspaces | MUST block web access |
| `bl-content/pages/` | Page source files | MUST block web access |
| `bl-content/tmp/` | Temporary files | MUST block web access |
| `bl-content/uploads/` | User uploads | Allow images only |
| `install.php` | Installer script | DELETE after install |
| `bl-kernel/boot/init.php` | Core config | Contains DEBUG_MODE |

---

## 🛡️ Default Credentials

| Item | Default Value | Change To |
|------|---------------|-----------|
| Admin username | `admin` | Custom username (via database) |
| Admin password | Set during install | 16+ char strong password |
| DEBUG_MODE | TRUE ❌ | FALSE ✓ |

---

## 🔐 Recommended File Permissions

### Standard Hosting
```
Directories: 755
Files: 644
bl-content/uploads/: 775
bl-content/tmp/: 775
```

### Shared Hosting (More Secure)
```
Directories: 750
Files: 640
bl-content/uploads/: 770
bl-content/tmp/: 770
```

### Set Permissions Command
```bash
# From Bludit root directory
find . -type d -exec chmod 755 {} \;
find . -type f -exec chmod 644 {} \;
chmod 775 bl-content/uploads/ bl-content/tmp/
```

---

## 🚦 Security Settings (Admin Panel)

**Location:** Settings → Advanced → Security

| Setting | Default | Recommended |
|---------|---------|-------------|
| Minutes blocked | 5 | 30 |
| Failures allowed | 10 | 5 |

---

## 🌐 Web Server Protection

### Apache .htaccess Rules (Root)
```apache
# Already present in .htaccess:
RewriteRule ^bl-content/(databases|workspaces|pages|tmp)/.*$ - [R=404,L]

# Add these:
Options -Indexes
Header set X-Frame-Options "SAMEORIGIN"
Header set X-Content-Type-Options "nosniff"
```

### Nginx (Add to server block)
```nginx
location ~ ^/bl-content/(databases|workspaces|pages|tmp)/ {
    deny all;
    return 404;
}
```

---

## 📋 Daily Security Checks (5 minutes)

1. **Check login attempts:**
   - Admin panel → Dashboard
   - Look for unusual login times/IPs

2. **Review syslog:**
   - File: `bl-content/databases/syslog.php`
   - Look for: Unexpected user changes, plugin installs

3. **Monitor logs:**
   ```bash
   tail -n 50 /var/log/apache2/error.log
   # or
   tail -n 50 /var/log/nginx/error.log
   ```

---

## 🔄 Weekly Security Tasks (30 minutes)

- [ ] Check for Bludit updates (Admin panel → About)
- [ ] Review user accounts (Remove unused accounts)
- [ ] Verify backup success
- [ ] Check file integrity (compare checksums)
- [ ] Review error logs for patterns
- [ ] Test restoration from backup

---

## 📅 Monthly Security Tasks (2 hours)

- [ ] Full security audit using checklist
- [ ] Update all plugins
- [ ] Review and rotate admin passwords
- [ ] Test security measures (run all test commands)
- [ ] Review and update security documentation
- [ ] Check for security advisories

---

## 🆘 Incident Response Quick Steps

### If Site Compromised:

1. **Isolate** - Take site offline immediately
   ```bash
   # Create maintenance page
   echo "Site under maintenance" > index.html
   ```

2. **Assess** - Check for damage
   - Review `bl-content/databases/syslog.php`
   - Check for new admin users in `users.php`
   - Review web server access logs
   - Look for modified files

3. **Contain** - Block attacker access
   - Change ALL passwords immediately
   - Add attacker IP to blacklist
   - Review security.php for banned IPs

4. **Restore** - From clean backup
   ```bash
   # Restore bl-content from backup
   tar -xzf backup.tar.gz
   ```

5. **Harden** - Prevent recurrence
   - Apply all security patches
   - Review and strengthen security
   - Update all components

6. **Document** - Record incident details
   - When discovered
   - What was compromised
   - How attacker gained access
   - Steps taken to remediate

---

## 🔍 Log File Locations

| Log Type | Location | What to Monitor |
|----------|----------|-----------------|
| Application | `bl-content/debug.txt` | PHP errors, warnings |
| System log | `bl-content/databases/syslog.php` | User actions, changes |
| Apache error | `/var/log/apache2/error.log` | Server errors |
| Apache access | `/var/log/apache2/access.log` | All requests |
| Nginx error | `/var/log/nginx/error.log` | Server errors |
| Nginx access | `/var/log/nginx/access.log` | All requests |

---

## 📞 Emergency Contacts

| Issue Type | Contact |
|------------|---------|
| Hosting issues | Your hosting provider |
| Bludit bugs | https://github.com/bludit/bludit/issues |
| Security questions | Bludit forum or GitHub |
| Server security | Your system administrator |

---

## 🔗 Quick Links

- **Admin Panel:** `https://yoursite.com/admin`
- **Bludit Docs:** https://docs.bludit.com
- **Security Forum:** https://forum.bludit.com
- **GitHub Issues:** https://github.com/bludit/bludit/issues

---

## 💡 Security Best Practices

1. ✓ Keep Bludit updated to latest version
2. ✓ Use strong, unique passwords (16+ characters)
3. ✓ Enable HTTPS everywhere
4. ✓ Regular backups (daily automated)
5. ✓ Monitor logs for suspicious activity
6. ✓ Limit admin access to trusted IPs (if possible)
7. ✓ Disable unused plugins
8. ✓ Use Web Application Firewall (WAF)
9. ✓ Keep PHP and server software updated
10. ✓ Test backups regularly

---

## ⚠️ Critical "Don'ts"

1. ❌ Never leave DEBUG_MODE enabled in production
2. ❌ Never use default/weak passwords
3. ❌ Never skip HTTPS on production sites
4. ❌ Never ignore security updates
5. ❌ Never store sensitive data unencrypted
6. ❌ Never leave install.php accessible
7. ❌ Never use 'admin' as username
8. ❌ Never trust user input without validation
9. ❌ Never disable security features "temporarily"
10. ❌ Never skip backups

---

## 📊 Security Status Indicators

### Green (Secure) ✅
- DEBUG_MODE = FALSE
- HTTPS enabled with valid certificate
- Strong passwords (16+ chars)
- Regular backups working
- All security headers present
- Database files return 404/403
- No security warnings in logs

### Yellow (Needs Attention) ⚠️
- Some security headers missing
- Weak password policy
- Backups not tested recently
- Minor security warnings in logs
- Some unused plugins active

### Red (Urgent Action Required) 🚨
- DEBUG_MODE = TRUE
- HTTP only (no HTTPS)
- Weak or default passwords
- Database files accessible
- No backups
- install.php still present
- Active security incidents

---

**Print Date:** ____________  
**Next Review:** ____________  
**Responsible Person:** ____________

---

**Keep this reference accessible for quick security checks!**
