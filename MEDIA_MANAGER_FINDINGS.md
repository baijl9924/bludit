# Media Manager Security Audit - Key Findings Summary

## Critical Issues

### 1. Missing Authorization in AJAX Endpoints (CRITICAL)
**Files:** `bl-kernel/ajax/list-images.php`, `bl-kernel/ajax/delete-image.php`

**Issue:** Any authenticated user can list and delete images from any page by supplying the target UUID. No ownership validation occurs.

**Impact:**
- Information disclosure (view other users' images)
- Unauthorized deletion of media files
- Content sabotage

**Fix:**
```php
// Add after line 21 in both files
if ($uuid && IMAGE_RESTRICT) {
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

### 2. Information Disclosure via Logging (HIGH)
**File:** `bl-kernel/helpers/filesystem.class.php:32`

**Issue:** Full file paths logged on every `listFiles()` call, exposing directory structure and UUIDs.

**Fix:**
```php
// Line 32 - Remove or wrap in DEBUG check
if (defined('DEBUG_MODE') && DEBUG_MODE && DEBUG_TYPE === 'TRACE') {
    error_log('Filesystem::listFiles() called');
}
```

### 3. UUID Parameter Tampering (HIGH)
**File:** `bl-kernel/ajax/save-as-draft.php`

**Issue:** Accepts arbitrary UUID and type parameters, allowing creation/modification of any page's autosave without ownership check.

**Fix:** Add ownership validation before `createPage()`/`editPage()` calls.

## High Priority Issues

### 4. No Rate Limiting
AJAX endpoints can be hammered to enumerate UUIDs and content metadata.

**Fix:** Implement session-based rate limiting in `bl-kernel/boot/admin.php` before AJAX handling.

### 5. Path Traversal Logic Error
**File:** `bl-kernel/helpers/sanitize.class.php:56`

The check `if (strpos($fullPath, $real)!==0)` is backward - should verify real path is within trusted base.

### 6. XSS Risk in Media UI
**File:** `bl-kernel/admin/themes/booty/html/media.php:101-118`

Filenames embedded in onclick handlers without proper escaping.

**Fix:** Use data attributes and event delegation instead of inline onclick.

## Medium Priority Issues

### 7. Race Conditions
No file locking for concurrent upload/delete operations.

### 8. Insufficient UUID Validation
Format and existence not validated before operations.

### 9. IMAGE_RESTRICT Security Dependency
When disabled, all authorization benefits are lost. Needs documentation.

## Quick Reference: Attack Vectors

1. **Unauthorized Media Access:**
   ```javascript
   $.post("ajax/list-images", {tokenCSRF: token, uuid: "victim-uuid", path: "thumbnails"})
   ```

2. **Unauthorized Deletion:**
   ```javascript
   $.post("ajax/delete-image", {tokenCSRF: token, filename: "file.jpg", uuid: "victim-uuid"})
   ```

3. **UUID Enumeration:**
   Rapid-fire requests to list-images with sequential UUIDs (no rate limit)

4. **Autosave Poisoning:**
   ```javascript
   bluditAjax.saveAsDraft("victim-uuid", "Malicious", "Content")
   ```

## Testing Commands

```bash
# Check for debug logging
grep -r "error_log" bl-kernel/helpers/filesystem.class.php

# Find all AJAX endpoints
ls -la bl-kernel/ajax/

# Check authorization in controllers
grep -r "checkRole" bl-kernel/admin/controllers/

# Verify CSRF protection
grep -r "tokenCSRF" bl-kernel/boot/rules/
```

## Recommended Action Plan

**Week 1:**
- Fix critical authorization issues in AJAX endpoints
- Remove debug logging from Filesystem::listFiles
- Add UUID ownership validation

**Week 2:**
- Implement rate limiting
- Fix Sanitize::pathFile logic
- Add proper JavaScript escaping

**Week 3:**
- Implement file locking
- Create centralized UUID validation function
- Add security documentation for IMAGE_RESTRICT

## References

- Full audit report: `MEDIA_MANAGER_SECURITY_AUDIT.md`
- OWASP Authorization: https://owasp.org/www-project-web-security-testing-guide/
- CWE-862 (Missing Authorization): https://cwe.mitre.org/data/definitions/862.html
