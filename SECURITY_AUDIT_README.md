# Security Audit: Media Manager Subsystem

## Overview

This security audit examines the Bludit CMS 3.16.2 media management subsystem, covering AJAX endpoints, admin integrations, and client-side scripts. The audit identified **critical authorization vulnerabilities** that allow authenticated users to bypass ownership boundaries and access/manipulate other users' media files.

## Deliverables

### 1. MEDIA_MANAGER_SECURITY_AUDIT.md
**Comprehensive audit report** including:
- Executive summary
- Detailed vulnerability analysis with code references
- Risk assessment matrix
- Proof-of-concept demonstrations
- Mitigation strategies with code examples
- Test environment setup instructions

**Target Audience:** Security teams, senior developers, technical management

### 2. MEDIA_MANAGER_FINDINGS.md
**Quick reference summary** including:
- Critical/high/medium priority issues
- One-line descriptions and code locations
- Quick fix code snippets
- Attack vector examples
- Recommended action plan with timeline

**Target Audience:** Development team, quick triage

### 3. MEDIA_MANAGER_POC.html
**Interactive proof-of-concept demonstration** including:
- Browser-based PoC interface
- Five executable attack scenarios
- Live demo mode with simulated results
- Real execution mode when run in Bludit admin context
- Educational descriptions of each vulnerability

**Target Audience:** Security researchers, penetration testers, QA team

## Key Findings Summary

### Critical Vulnerabilities

1. **Missing Authorization in AJAX Endpoints** (Score: 9.0/10)
   - Files: `bl-kernel/ajax/list-images.php`, `delete-image.php`
   - Impact: Any authenticated user can list/delete images from any page
   - Status: UNPATCHED

2. **Information Disclosure via Logging** (Score: 6.5/10)
   - File: `bl-kernel/helpers/filesystem.class.php:32`
   - Impact: Full file paths and UUIDs logged to error log
   - Status: UNPATCHED

3. **UUID Parameter Tampering** (Score: 7.5/10)
   - File: `bl-kernel/ajax/save-as-draft.php`
   - Impact: Attackers can corrupt autosaves or create spam drafts
   - Status: UNPATCHED

### Attack Scenarios Demonstrated

- **PoC #1:** Unauthorized image listing from other users' pages
- **PoC #2:** Unauthorized deletion of media files
- **PoC #3:** Rapid UUID enumeration (no rate limiting)
- **PoC #4:** Autosave poisoning and storage exhaustion
- **PoC #5:** Path traversal logic verification

## Files Examined

### AJAX Endpoints
- `bl-kernel/ajax/list-images.php` - Image listing endpoint
- `bl-kernel/ajax/delete-image.php` - Image deletion endpoint
- `bl-kernel/ajax/content-get-list.php` - Content search endpoint
- `bl-kernel/ajax/save-as-draft.php` - Autosave endpoint
- `bl-kernel/ajax/upload-images.php` - Upload endpoint

### Core Classes
- `bl-kernel/helpers/filesystem.class.php` - File operations
- `bl-kernel/helpers/sanitize.class.php` - Input validation
- `bl-kernel/functions.php` - Core helper functions
- `bl-kernel/boot/admin.php` - Admin bootstrap and auth

### UI Components
- `bl-kernel/admin/themes/booty/html/media.php` - Media manager UI
- `bl-kernel/js/bludit-ajax.php` - AJAX client library
- `bl-kernel/admin/controllers/edit-content.php` - Content editor
- `bl-kernel/admin/controllers/new-content.php` - New content form

## Methodology

### 1. Static Code Analysis
- Traced request flow from UI to backend
- Analyzed authorization checks in controllers vs. AJAX
- Examined input validation and sanitization
- Reviewed configuration flag dependencies

### 2. Parameter Analysis
- `pageNumber` - Validated as integer, no boundary checks
- `uuid` - Minimal format validation, no ownership checks
- `path` - Whitelist-based (only "thumbnails" allowed)
- `filename` - Sanitized but not ownership-validated

### 3. Security Control Review
- **Authentication:** ✓ Present (session-based)
- **Authorization:** ✗ Missing in AJAX endpoints
- **CSRF Protection:** ✓ Present (tokenCSRF)
- **Rate Limiting:** ✗ Not implemented
- **Input Validation:** ~ Partial (format but not ownership)
- **Path Traversal Prevention:** ~ Flawed implementation

### 4. Configuration Flags
- `IMAGE_RESTRICT` - Controls per-page vs. shared uploads
- `IMAGE_RELATIVE_TO_ABSOLUTE` - URL format setting
- `CHECK_SYMBOLIC_LINKS` - Path resolution mode
- `DEBUG_MODE` - Logging verbosity

## Recommendations Priority

### Immediate (Week 1) - Critical Risk
1. ✅ Add ownership validation to `list-images.php` and `delete-image.php`
2. ✅ Remove debug logging from `Filesystem::listFiles()`
3. ✅ Validate UUID ownership in `save-as-draft.php`

### High Priority (Week 2) - High Risk
4. ⬜ Implement rate limiting on AJAX endpoints
5. ⬜ Fix `Sanitize::pathFile()` logic error
6. ⬜ Add proper JavaScript escaping in media UI

### Medium Priority (Week 3-4) - Medium Risk
7. ⬜ Implement file locking for concurrent operations
8. ⬜ Create centralized UUID validation function
9. ⬜ Document IMAGE_RESTRICT security implications
10. ⬜ Filter content-get-list by ownership

## Testing Instructions

### Manual Testing

1. **Setup Test Environment:**
   ```bash
   # Install Bludit 3.16.2
   # Create two test users: author1 and author2
   ```

2. **Test Unauthorized Access:**
   ```bash
   # As author2: Create a page and upload images
   # As author1: Open browser DevTools console
   # Execute PoC scripts from MEDIA_MANAGER_POC.html
   ```

3. **Verify Vulnerability:**
   ```javascript
   // In browser console as author1
   $.post("admin/ajax/list-images", {
       tokenCSRF: tokenCSRF,
       uuid: "author2_page_uuid",
       path: "thumbnails"
   }, console.log);
   // Expected: Should reject with 403
   // Actual: Returns author2's image list
   ```

### Automated Testing

```bash
# Grep for vulnerable patterns
grep -r "ajaxResponse" bl-kernel/ajax/*.php | grep -v "checkRole\|username"

# Check for authorization in AJAX files
for file in bl-kernel/ajax/*.php; do
    echo "=== $file ==="
    grep -E "login->role|page->username|checkRole" "$file" || echo "NO AUTH FOUND"
done

# Verify logging
grep -n "error_log" bl-kernel/helpers/filesystem.class.php
```

## Mitigation Code Samples

### Fix #1: Add Authorization to list-images.php

```php
// After line 21 in bl-kernel/ajax/list-images.php
if ($uuid && IMAGE_RESTRICT) {
    // Validate ownership before listing images
    global $pages, $login;
    try {
        $pageKey = $pages->getByUUID($uuid);
        if ($pageKey) {
            $page = new Page($pageKey);
            if ($login->role() !== 'admin' && $page->username() !== $login->username()) {
                ajaxResponse(1, 'You do not have sufficient permissions.');
            }
        } else {
            ajaxResponse(1, 'Invalid page UUID.');
        }
    } catch (Exception $e) {
        ajaxResponse(1, 'Error validating page ownership.');
    }
}
```

### Fix #2: Remove Debug Logging

```php
// Line 32 in bl-kernel/helpers/filesystem.class.php
// REMOVE THIS LINE:
error_log($path . $regex . '.' . $extension);

// OR wrap in conditional:
if (defined('DEBUG_MODE') && DEBUG_MODE && DEBUG_TYPE === 'TRACE') {
    error_log('Filesystem::listFiles() called');
}
```

### Fix #3: Rate Limiting

```php
// In bl-kernel/boot/admin.php before line 48
if ($layout['slug']==='ajax') {
    if ($login->isLogged()) {
        // Implement rate limiting
        $rateLimitKey = 'ajax_rate_' . $login->username();
        if (!isset($_SESSION[$rateLimitKey])) {
            $_SESSION[$rateLimitKey] = array('count' => 0, 'reset' => time() + 60);
        }
        if (time() > $_SESSION[$rateLimitKey]['reset']) {
            $_SESSION[$rateLimitKey] = array('count' => 0, 'reset' => time() + 60);
        }
        $_SESSION[$rateLimitKey]['count']++;
        if ($_SESSION[$rateLimitKey]['count'] > 60) {
            ajaxResponse(1, 'Rate limit exceeded.');
        }
        // ... continue normal flow
    }
}
```

## Impact Assessment

### Before Mitigation
- **Confidentiality:** HIGH - Image URLs and metadata exposed
- **Integrity:** HIGH - Unauthorized deletion possible
- **Availability:** MEDIUM - Storage exhaustion via spam drafts

### After Mitigation
- **Confidentiality:** LOW - Proper ownership boundaries
- **Integrity:** LOW - Delete operations validated
- **Availability:** LOW - Rate limiting prevents abuse

## References

- Bludit CMS: https://www.bludit.com/
- OWASP Authorization Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- CWE-862 Missing Authorization: https://cwe.mitre.org/data/definitions/862.html
- CWE-639 Authorization Bypass: https://cwe.mitre.org/data/definitions/639.html
- CWE-22 Path Traversal: https://cwe.mitre.org/data/definitions/22.html

## Audit Metadata

- **Version Tested:** Bludit 3.16.2
- **Audit Date:** 2024
- **Branch:** security/audit-media-manager
- **Scope:** Media management subsystem
- **Methodology:** Static analysis + manual verification
- **Status:** Complete

## Contact

For questions about this audit or to report additional findings:
- Review the detailed report: `MEDIA_MANAGER_SECURITY_AUDIT.md`
- Quick reference: `MEDIA_MANAGER_FINDINGS.md`
- Interactive demo: `MEDIA_MANAGER_POC.html`

---

**Disclaimer:** This audit was conducted for authorized security review purposes. All vulnerabilities documented here should be treated as confidential until patches are released.
