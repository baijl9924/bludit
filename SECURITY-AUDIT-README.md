# Bludit REST API Security Audit - Documentation

This directory contains a comprehensive security audit of the Bludit CMS 3.16.2 REST API plugin (`bl-plugins/api/plugin.php`).

---

## 📁 Audit Documents

### 1. **SECURITY-AUDIT-EXECUTIVE-SUMMARY.md** (Start Here)
- **Audience:** Management, Decision Makers
- **Length:** ~15 pages
- **Content:** High-level overview of critical findings, CVE candidates, risk assessment, immediate remediation plan

**Key Takeaways:**
- 2 CRITICAL vulnerabilities (Remote Code Execution)
- 4 HIGH vulnerabilities (Authentication Bypass)
- 5 MEDIUM vulnerabilities (Information Disclosure)
- Phase 1 fixes can be deployed in ~2 hours

---

### 2. **SECURITY-AUDIT-REST-API.md** (Full Technical Report)
- **Audience:** Security Engineers, Developers
- **Length:** ~50 pages
- **Content:** Detailed vulnerability analysis with code snippets, attack scenarios, mitigation code, compliance assessment

**Sections:**
1. Authentication & Token Validation
2. File Upload Vulnerabilities
3. CORS Policy Misconfiguration
4. Input Handling & Sanitization
5. Authorization & Access Control
6. Error Handling & Information Disclosure
7. Missing Security Features
8. CVE Candidacy Summary
9. Comprehensive Mitigation Recommendations
10. Testing Recommendations
11. Compliance & Regulatory Considerations
12. Conclusion

---

### 3. **SECURITY-AUDIT-POC-SCRIPTS.sh** (Proof of Concept)
- **Audience:** Security Testers, QA Engineers
- **Type:** Executable Bash Script
- **Content:** 13 automated security tests with color-coded results

**Usage:**
```bash
# 1. Edit configuration section in script
nano SECURITY-AUDIT-POC-SCRIPTS.sh
# Set: TARGET, API_TOKEN, AUTH_TOKEN

# 2. Make executable (already done)
chmod +x SECURITY-AUDIT-POC-SCRIPTS.sh

# 3. Run tests
./SECURITY-AUDIT-POC-SCRIPTS.sh
```

**Tests Included:**
- File upload without authentication
- PHP file upload (RCE)
- Path traversal in image upload
- User enumeration
- CORS policy validation
- Rate limiting check
- Information disclosure
- Settings exposure
- Token TTL validation
- MIME type validation
- Path traversal in getFiles
- Session fixation
- Request size limits

⚠️ **Warning:** Only run against systems you own or have explicit permission to test.

---

## 🔴 Critical Vulnerabilities Summary

### 1. Remote Code Execution via File Upload
**File:** `bl-plugins/api/plugin.php:203-207, 732-765`

```php
// VULNERABLE CODE (Line 204)
elseif (($method === 'POST') && ($parameters[0] === 'files') && !empty($parameters[1])) {
    $pageKey = $parameters[1];
    $data = $this->uploadFile($pageKey);  // Missing $writePermissions check!
}
```

**Fix:**
```php
// Add $writePermissions check
elseif (($method === 'POST') && ($parameters[0] === 'files') 
        && !empty($parameters[1]) && $writePermissions) {
```

**Impact:** Anyone with read-only API token can upload PHP shells → RCE

---

### 2. No File Extension/MIME Validation
**File:** `bl-plugins/api/plugin.php:732-765`

```php
// uploadFile() has NO validation
$filename = $_FILES['file']['name'];  // Accepts .php, .exe, anything!
$absolutePath = PATH_UPLOADS_PAGES . $pageKey . DS . $filename;
Filesystem::mv($_FILES['file']['tmp_name'], $absolutePath);
```

**Fix:** Add whitelist validation (see full report section 2.1)

**Impact:** Upload executable files → RCE, malware distribution

---

### 3. Authentication Token Never Expires
**File:** `bl-plugins/api/plugin.php:105-123`

```php
// NO TTL CHECK!
$username = $users->getByAuthToken($inputs['authentication']);
if ($username !== false) {
    // Token accepted even if expired
}
```

**Fix:**
```php
$tokenAuthTTL = $user->getValue('tokenAuthTTL');
if ($tokenAuthTTL) {
    $ttl = DateTime::createFromFormat(DB_DATE_FORMAT, $tokenAuthTTL);
    if (new DateTime() > $ttl) {
        $this->response(401, 'Unauthorized', array('message' => 'Token expired.'));
    }
}
```

**Impact:** Stolen tokens valid forever, survives password changes

---

### 4. Path Traversal in Image Upload
**File:** `bl-plugins/api/plugin.php:482-533`

```php
// NO VALIDATION on uuid parameter
if (isset($inputs['uuid']) && IMAGE_RESTRICT) {
    $imageDirectory = PATH_UPLOADS_PAGES . $inputs['uuid'] . DS;  // Path traversal!
}
```

**Fix:**
```php
if (isset($inputs['uuid'])) {
    if (Text::stringContains($inputs['uuid'], '..', false) ||
        Text::stringContains($inputs['uuid'], DS, false)) {
        return error;
    }
}
```

**Impact:** Upload files to arbitrary directories, XSS via SVG

---

## 📊 Vulnerability Breakdown

```
CRITICAL (Remote Code Execution)         █████████░ 2 issues
HIGH (Authentication/Authorization)      ████████░░ 4 issues  
MEDIUM (Information Disclosure)          ███████░░░ 5 issues
LOW (Error Handling)                     ███░░░░░░░ 3 issues
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TOTAL VULNERABILITIES: 14
```

---

## 🎯 Quick Start - Immediate Actions

### For System Administrators

1. **Assess Risk**
   ```bash
   # Check if API plugin is enabled
   ls -la bl-plugins/api/
   
   # Check for suspicious uploads
   find bl-content/uploads -name "*.php" -o -name "*.exe"
   
   # Review access logs
   grep "/api/" /var/log/nginx/access.log | grep -v "200"
   ```

2. **Immediate Mitigation**
   - Option A: Disable plugin (`bl-plugins/api/metadata.json` → set `"installed": false`)
   - Option B: Apply Phase 1 patches (see Executive Summary)
   - Option C: Restrict API access via firewall/WAF

3. **Investigation**
   - Review user database for unknown users
   - Check for unauthorized file uploads
   - Audit page modifications
   - Search logs for brute force attempts

---

### For Developers

1. **Review Full Report**
   - Read `SECURITY-AUDIT-REST-API.md` sections 1-7
   - Focus on vulnerabilities affecting your deployment

2. **Apply Patches**
   - Phase 1 (Critical): ~2 hours
     - File upload authorization
     - File type validation
     - Path traversal fixes
   - Phase 2 (High): ~5 hours
     - Rate limiting
     - Token TTL validation
     - CORS fixes
   - Phase 3 (Medium): ~2 days
     - Audit logging
     - Request signing
     - Input validation

3. **Test Thoroughly**
   ```bash
   # Run POC tests
   ./SECURITY-AUDIT-POC-SCRIPTS.sh
   
   # Manual testing
   # - Upload various file types
   # - Test authentication with expired tokens
   # - Verify CORS headers
   # - Test rate limiting
   ```

4. **Deploy Securely**
   - Use HTTPS only
   - Implement WAF rules
   - Enable audit logging
   - Monitor for suspicious activity

---

### For Security Researchers

1. **CVE Reporting**
   - Vulnerabilities 1-4 are CVE candidates
   - Coordinate with Bludit security team
   - Follow responsible disclosure

2. **Additional Research Areas**
   - Session management edge cases
   - Race conditions in file uploads
   - JSON parser vulnerabilities
   - Denial of service vectors

3. **Bug Bounty Considerations**
   - Check if Bludit has bug bounty program
   - Verify scope includes REST API plugin
   - Follow reporting guidelines

---

## 🔧 Remediation Roadmap

### Phase 1: Critical (Deploy Immediately - 2 hours)
- [x] File upload authorization
- [x] File extension whitelist
- [x] MIME type validation
- [x] Path traversal checks

**Risk Reduction:** CRITICAL → MEDIUM

---

### Phase 2: High Priority (Deploy Within 1 Week - 5 hours)
- [ ] Rate limiting on authentication
- [ ] Token TTL validation
- [ ] CORS policy restriction
- [ ] User endpoint authentication
- [ ] Security headers

**Risk Reduction:** MEDIUM → LOW

---

### Phase 3: Medium Priority (Deploy Within 1 Month - 2 days)
- [ ] Comprehensive audit logging
- [ ] Request signing (HMAC)
- [ ] Input validation framework
- [ ] Error handling improvements
- [ ] Documentation updates

**Risk Reduction:** LOW → MINIMAL

---

## 📋 Checklist - Before Going Live

**Security:**
- [ ] All Phase 1 patches applied
- [ ] Rate limiting implemented
- [ ] CORS restricted to specific domains
- [ ] Token expiration validated
- [ ] Audit logging enabled
- [ ] Security headers configured

**Testing:**
- [ ] POC scripts run successfully (all tests PASS)
- [ ] Manual penetration testing completed
- [ ] File upload restrictions verified
- [ ] Authentication mechanisms tested
- [ ] CORS policy validated
- [ ] Error handling reviewed

**Monitoring:**
- [ ] Log aggregation configured
- [ ] Alert rules for failed authentication
- [ ] Alert rules for suspicious file uploads
- [ ] Alert rules for rate limit violations
- [ ] Dashboard for API metrics

**Documentation:**
- [ ] API security guidelines published
- [ ] Token management procedures documented
- [ ] Incident response plan updated
- [ ] User communication prepared (if breach)

---

## 🔍 Additional Resources

### Vulnerability References

**CWE (Common Weakness Enumeration):**
- CWE-434: Unrestricted Upload of File with Dangerous Type
- CWE-22: Improper Limitation of a Pathname to a Restricted Directory
- CWE-287: Improper Authentication
- CWE-352: Cross-Site Request Forgery (CSRF)
- CWE-79: Cross-site Scripting (XSS)

**OWASP:**
- API Security Top 10: https://owasp.org/www-project-api-security/
- API2:2023 - Broken Authentication
- API3:2023 - Broken Object Property Level Authorization
- API5:2023 - Broken Function Level Authorization
- API8:2023 - Security Misconfiguration

**MITRE ATT&CK:**
- T1190: Exploit Public-Facing Application
- T1078: Valid Accounts
- T1083: File and Directory Discovery
- T1005: Data from Local System

---

### Code References

**Comparison Files (Good Examples):**
- `bl-kernel/ajax/upload-images.php` - Has proper path traversal checks
- `bl-kernel/ajax/upload-images.php` - Has MIME type validation
- `bl-kernel/login.class.php` - Has proper session fingerprinting

**Affected Code:**
- `bl-plugins/api/plugin.php` (Main file - 767 lines)
  - Lines 88-100: Token validation
  - Lines 105-123: Authentication token handling
  - Lines 203-207: File upload endpoint routing
  - Lines 230-254: Input method handling
  - Lines 294-301: Response with CORS
  - Lines 482-533: uploadImage() function
  - Lines 732-765: uploadFile() function

---

## 📞 Support & Questions

### For Technical Questions
Review the detailed technical report: `SECURITY-AUDIT-REST-API.md`

### For Implementation Help
Each vulnerability section includes:
- Vulnerable code snippet
- Fixed code snippet
- Explanation of changes
- Testing recommendations

### For Risk Assessment
Review executive summary: `SECURITY-AUDIT-EXECUTIVE-SUMMARY.md`

### For Testing
Use proof-of-concept scripts: `SECURITY-AUDIT-POC-SCRIPTS.sh`

---

## 📝 Audit Metadata

**Audit Date:** 2024  
**Bludit Version:** 3.16.2  
**Plugin Version:** Latest (as of audit date)  
**Audit Scope:** 
- Authentication mechanisms
- Authorization controls
- Input validation and sanitization
- File upload operations
- CORS policy
- Error handling
- Session management

**Methodology:**
- Manual source code review
- Vulnerability analysis
- Attack scenario modeling
- Proof-of-concept development
- Comparative analysis (AJAX vs API endpoints)
- OWASP Top 10 mapping
- CWE classification

**Tools Used:**
- Static code analysis
- Curl for endpoint testing
- Custom bash scripts for automation

**Lines of Code Reviewed:** ~767 (API plugin) + ~500 (related files)

---

## 🏆 Acknowledgments

This audit was conducted to improve the security posture of Bludit CMS and protect its users. All vulnerabilities were documented with the intention of responsible disclosure and remediation.

**Goal:** Make the REST API plugin secure by design, resilient against common attacks, and compliant with security best practices.

---

## ⚠️ Disclaimer

This audit is provided for educational and security improvement purposes. The proof-of-concept scripts should only be used on systems you own or have explicit written permission to test. Unauthorized testing may be illegal in your jurisdiction.

The audit findings are accurate as of the audit date for Bludit version 3.16.2. Future versions may address some or all of these issues. Always verify findings against your specific version.

---

**Last Updated:** 2024  
**Audit Status:** COMPLETE  
**Total Vulnerabilities:** 14 (2 Critical, 4 High, 5 Medium, 3 Low)  
**CVE Candidates:** 4-7 vulnerabilities qualify
