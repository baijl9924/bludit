# Security Recommendations Summary
## Bludit 3.16.2 Third-Party Dependencies

**Date:** 2024  
**Status:** Action Required

---

## Critical Actions (Week 1)

### 1. Update Parsedown (URGENT)

**Current Version:** 1.7.4 (VULNERABLE)  
**Target Version:** 1.7.5 or higher  
**CVEs:** CVE-2021-39165, CVE-2022-39246, CVE-2022-39247, CVE-2024-48301  
**CVSS Score:** 7.5 (HIGH)

#### Steps:
1. Download Parsedown 1.7.5:
   ```bash
   curl -o bl-kernel/parsedown.class.php \
     https://raw.githubusercontent.com/erusev/parsedown/1.7.5/Parsedown.php
   ```

2. Enable safe mode in `bl-kernel/pagex.class.php`:
   ```php
   // Replace lines 80-83 with:
   if (MARKDOWN_PARSER) {
       $parsedown = new Parsedown();
       $parsedown->setSafeMode(true);
       $content = $parsedown->text($content);
   }
   ```

3. Test thoroughly:
   - Create new page with Markdown content
   - Verify HTML rendering
   - Test XSS payloads are blocked

**Estimated Effort:** 1-2 hours  
**Risk if Delayed:** High - Directly exploitable XSS vulnerabilities

---

## High Priority Actions (Month 1)

### 2. Update TinyMCE

**Current Version:** 5.10.5 (VULNERABLE)  
**Target Version:** 6.8.0 or higher  
**CVEs:** CVE-2022-23494, CVE-2023-38545, CVE-2023-45819, CVE-2023-48702  
**CVSS Score:** 6.1 (MEDIUM)

#### Steps:
1. Download TinyMCE 6.8.x from https://www.tiny.cloud/get-tiny/self-hosted/
2. Replace `bl-plugins/tinymce/tinymce/` directory
3. Update `bl-plugins/tinymce/metadata.json` version field
4. Test admin content editor:
   - Create/edit pages
   - Test media upload
   - Verify toolbar functionality

#### Configuration Hardening:
Update `bl-plugins/tinymce/plugin.php` line 140:
```javascript
// Replace:
valid_elements: "*[*]",

// With:
valid_elements: 'p,br,strong/b,em/i,ul,ol,li,a[href|title|target],img[src|alt|width|height],h1,h2,h3,h4,h5,h6,blockquote,code,pre,table,tbody,thead,tr,td,th',
```

**Estimated Effort:** 4-6 hours  
**Risk if Delayed:** Medium - Admin-to-admin XSS attacks possible

---

### 3. Update EasyMDE

**Current Version:** 2.18.0 (VULNERABLE)  
**Target Version:** 2.19.0 or higher  
**CVEs:** CVE-2023-37895, CVE-2023-37904 (CodeMirror)  
**CVSS Score:** 6.1 (MEDIUM)

#### Steps:
1. Download EasyMDE 2.19.0 from https://github.com/Ionaru/easy-markdown-editor/releases
2. Replace `bl-plugins/easymde/js/easymde.min.js`
3. Update `bl-plugins/easymde/metadata.json` version field
4. Test Markdown editor in admin:
   - Create/edit pages
   - Test preview functionality
   - Verify toolbar operations

**Estimated Effort:** 2-3 hours  
**Risk if Delayed:** Medium - Admin-to-admin XSS attacks possible

---

## Medium Priority Actions (Quarter 1)

### 4. Implement Content Security Policy

Add CSP headers to mitigate XSS attacks even if vulnerabilities exist.

#### Implementation:
Add to `.htaccess` (Apache) or `bl-kernel/boot/init.php`:

**Apache (.htaccess):**
```apache
# Content Security Policy
Header set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self';"
```

**PHP (bl-kernel/boot/init.php):**
```php
// Add after session_start() or early in boot process
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self';");
```

**Note:** Start with `Content-Security-Policy-Report-Only` mode to test without blocking, then switch to enforcement.

**Estimated Effort:** 4-8 hours (testing required)  
**Impact:** Reduces XSS exploitation surface

---

### 5. Plan Bootstrap 5 Migration

**Current Version:** 4.6.2 (END-OF-LIFE)  
**Target Version:** 5.3.3 or higher  
**CVEs:** CVE-2024-6531, CVE-2024-6484  
**Breaking Changes:** Yes (major version upgrade)

#### Migration Steps:
1. Review Bootstrap 5 migration guide: https://getbootstrap.com/docs/5.3/migration/
2. Key changes to address:
   - jQuery dependency removed
   - CSS class naming changes
   - JavaScript plugin API changes
   - Dropped IE11 support
3. Update all theme templates
4. Test responsive layouts
5. Update admin area styles

**Estimated Effort:** 40-80 hours (extensive testing required)  
**Timeline:** 90-120 days  
**Impact:** Long-term security and feature improvements

---

### 6. Identify & Document Unversioned Libraries

**Affected Libraries:**
- jQuery DateTimePicker
- jQuery Sortable
- jstz

#### Steps:
1. Use `strings` command to extract version info:
   ```bash
   strings bl-kernel/js/jquery.datetimepicker.full.min.js | grep -i version
   ```
2. Compare file hashes with known releases
3. Check file sizes and dates
4. Document findings in `dependencies.json`

**Create `dependencies.json`:**
```json
{
  "last_updated": "2024-XX-XX",
  "dependencies": {
    "parsedown": {
      "version": "1.7.5",
      "location": "bl-kernel/parsedown.class.php",
      "upstream": "https://github.com/erusev/parsedown"
    },
    "tinymce": {
      "version": "6.8.0",
      "location": "bl-plugins/tinymce/tinymce/",
      "upstream": "https://www.tiny.cloud/"
    },
    "jquery-datetimepicker": {
      "version": "TBD",
      "location": "bl-kernel/js/jquery.datetimepicker.full.min.js",
      "upstream": "https://github.com/xdan/datetimepicker"
    }
  }
}
```

**Estimated Effort:** 4-6 hours  
**Impact:** Enables vulnerability tracking

---

## Low Priority Actions (Opportunistic)

### 7. Update jQuery

**Current Version:** 3.7.0  
**Target Version:** 3.7.1+  
**Status:** No critical vulnerabilities

Update during next maintenance window for bug fixes and improvements.

---

### 8. Replace Abandoned Libraries

**jstz (Timezone detection):**
- Last updated: 2013
- Status: Abandoned
- Replacement: Use native `Intl.DateTimeFormat().resolvedOptions().timeZone`

**Modern alternative:**
```javascript
// Replace jstz with:
const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
console.log(timezone); // e.g., "America/New_York"
```

**Estimated Effort:** 2-4 hours  
**Impact:** Reduces technical debt

---

## Implementation Roadmap

### Week 1
- ✅ Update Parsedown to 1.7.5+
- ✅ Enable Parsedown safe mode
- ✅ Test Markdown parsing

### Weeks 2-4
- ⬜ Update TinyMCE to 6.8+
- ⬜ Restrict TinyMCE valid_elements
- ⬜ Update EasyMDE to 2.19+
- ⬜ Test all admin editors

### Month 2
- ⬜ Implement Content Security Policy (report-only)
- ⬜ Identify unversioned library versions
- ⬜ Create dependencies.json manifest
- ⬜ Test CSP in production

### Month 3
- ⬜ Enable CSP enforcement
- ⬜ Begin Bootstrap 5 migration planning
- ⬜ Document migration requirements
- ⬜ Create test/staging environment

### Quarter 2
- ⬜ Execute Bootstrap 5 migration
- ⬜ Update all themes
- ⬜ Replace abandoned libraries (jstz)
- ⬜ Comprehensive security testing

---

## Testing Checklist

### Before Any Update
- [ ] Full backup of installation
- [ ] Database/content backup (if applicable)
- [ ] Test in staging environment
- [ ] Document current functionality

### After Each Update
- [ ] Content creation workflow
- [ ] Content editing workflow
- [ ] Media upload functionality
- [ ] Admin area navigation
- [ ] Public page rendering
- [ ] Theme compatibility
- [ ] Plugin compatibility
- [ ] Browser compatibility (Chrome, Firefox, Safari, Edge)
- [ ] Mobile responsiveness

### Security Testing
- [ ] XSS payload injection attempts
- [ ] Markdown sanitization verification
- [ ] HTML filtering verification
- [ ] CSP compliance check
- [ ] Authentication flow testing

---

## Maintenance Schedule

### Monthly
- Review CVE databases for dependency vulnerabilities
- Check vendor security advisories
- Monitor GitHub Security Advisories

### Quarterly
- Update dependencies to latest patch versions
- Review and update dependencies.json
- Run security scans (npm audit, Snyk, etc.)

### Annually
- Comprehensive security audit
- Penetration testing
- Major version updates evaluation
- Dependency review and cleanup

---

## Additional Security Measures

### 1. HTML Sanitization
Consider integrating HTMLPurifier for robust HTML sanitization:

```php
// Install HTMLPurifier
// composer require ezyang/htmlpurifier

// In bl-kernel/pagex.class.php:
$config = HTMLPurifier_Config::createDefault();
$purifier = new HTMLPurifier($config);
$content = $purifier->purify($content);
```

### 2. Rate Limiting
Implement rate limiting for content creation to prevent automated attacks:

```php
// Limit: 10 page creations per hour per user
if (rateLimitExceeded($userId, 'page_creation', 10, 3600)) {
    throw new Exception('Rate limit exceeded');
}
```

### 3. Audit Logging
Log all content modifications for security monitoring:

```php
// Log content changes
logSecurityEvent('content_modified', [
    'user' => $currentUser,
    'page' => $pageKey,
    'action' => 'update',
    'timestamp' => time()
]);
```

### 4. Two-Factor Authentication
Consider implementing 2FA for admin accounts:
- Use existing plugin or develop custom solution
- Reduces impact of credential theft
- Protects against stored XSS exploitation

---

## Resources

### Vulnerability Databases
- National Vulnerability Database: https://nvd.nist.gov/
- Snyk Vulnerability DB: https://snyk.io/vuln/
- GitHub Security Advisories: https://github.com/advisories

### Library Documentation
- Parsedown: https://parsedown.org/
- TinyMCE: https://www.tiny.cloud/docs/
- EasyMDE: https://github.com/Ionaru/easy-markdown-editor
- Bootstrap: https://getbootstrap.com/

### Security Best Practices
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- Content Security Policy: https://content-security-policy.com/
- XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html

---

## Support & Questions

For questions or concerns about these recommendations:
1. Review the full audit document: `THIRD_PARTY_SECURITY_AUDIT.md`
2. Check dependency matrix: `DEPENDENCY_MATRIX.csv`
3. Consult vendor security advisories
4. Test thoroughly in staging environment before production deployment

**Remember:** Security is an ongoing process. Regular updates and monitoring are essential to maintaining a secure installation.
