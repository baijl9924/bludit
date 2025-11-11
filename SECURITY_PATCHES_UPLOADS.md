# Security Patches for Upload Module Vulnerabilities

This document provides detailed code patches to remediate the vulnerabilities identified in the security audit.

---

## CRITICAL: Patch for CVE-2024-XXXXX - Arbitrary File Upload via API

**File:** `bl-plugins/api/plugin.php`  
**Function:** `uploadFile()` (lines 732-765)

### Current Vulnerable Code:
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

    $filename = $_FILES['file']['name'];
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

    return array(
        'status' => '1',
        'message' => 'Error moving the file to the final path.'
    );
}
```

### Patched Code:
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

    // SECURITY FIX: Validate pageKey for path traversal
    if (Text::stringContains($pageKey, DS, false) || 
        Text::stringContains($pageKey, '..', false)) {
        Log::set('Path traversal detected in uploadFile pageKey: ' . $pageKey, LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'Invalid page key.'
        );
    }

    // SECURITY FIX: Get original filename and validate
    $originalFilename = $_FILES['file']['name'];
    
    // Check for path traversal in filename
    if (Text::stringContains($originalFilename, DS, false) || 
        Text::stringContains($originalFilename, '..', false)) {
        Log::set('Path traversal detected in uploadFile filename: ' . $originalFilename, LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'Invalid filename.'
        );
    }

    // SECURITY FIX: Validate file extension against whitelist
    $fileExtension = Filesystem::extension($originalFilename);
    $fileExtension = Text::lowercase($fileExtension);
    
    // Define allowed extensions for general file uploads (more restrictive than images)
    $allowedExtensions = array('pdf', 'doc', 'docx', 'xls', 'xlsx', 'txt', 'zip', 
                               'gif', 'png', 'jpg', 'jpeg', 'svg', 'webp');
    
    if (!in_array($fileExtension, $allowedExtensions)) {
        Log::set('File extension not allowed in uploadFile: ' . $fileExtension, LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'File type not allowed. Allowed: ' . implode(', ', $allowedExtensions)
        );
    }

    // SECURITY FIX: Validate MIME type
    $fileMimeType = Filesystem::mimeType($_FILES['file']['tmp_name']);
    if ($fileMimeType === false) {
        Log::set('Unable to determine MIME type in uploadFile', LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'Unable to determine file type.'
        );
    }

    // Define allowed MIME types (expand as needed)
    $allowedMimeTypes = array(
        'application/pdf',
        'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'application/vnd.ms-excel',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'text/plain',
        'application/zip',
        'image/gif',
        'image/png',
        'image/jpeg',
        'image/svg+xml',
        'image/webp'
    );

    if (!in_array($fileMimeType, $allowedMimeTypes)) {
        Log::set('MIME type not allowed in uploadFile: ' . $fileMimeType, LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'File MIME type not allowed.'
        );
    }

    // SECURITY FIX: Sanitize filename
    $filename = Filesystem::nextFilename($originalFilename, PATH_UPLOADS_PAGES . $pageKey . DS);
    
    // SECURITY FIX: Validate file size
    $maxSize = 50 * 1024 * 1024; // 50MB
    if ($_FILES['file']['size'] > $maxSize) {
        Log::set('File too large in uploadFile: ' . $_FILES['file']['size'], LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'File too large. Maximum: 50MB'
        );
    }

    // Ensure directory exists
    $uploadDir = PATH_UPLOADS_PAGES . $pageKey . DS;
    if (!Filesystem::directoryExists($uploadDir)) {
        Filesystem::mkdir($uploadDir, true);
    }

    $absoluteURL = DOMAIN_UPLOADS_PAGES . $pageKey . '/' . $filename;
    $absolutePath = PATH_UPLOADS_PAGES . $pageKey . DS . $filename;
    
    // SECURITY FIX: Log upload attempt
    Log::set('API file upload: user=' . Session::get('username') . 
             ' file=' . $filename . 
             ' size=' . $_FILES['file']['size'] . 
             ' mime=' . $fileMimeType, 
             LOG_TYPE_INFO);
    
    if (Filesystem::mv($_FILES['file']['tmp_name'], $absolutePath)) {
        chmod($absolutePath, 0644);
        return array(
            'status' => '0',
            'message' => 'File uploaded.',
            'filename' => $filename,
            'absolutePath' => $absolutePath,
            'absoluteURL' => $absoluteURL
        );
    }

    return array(
        'status' => '1',
        'message' => 'Error moving the file to the final path.'
    );
}
```

---

## HIGH: Patch for CVE-2024-YYYYY - Path Traversal in API Image Upload

**File:** `bl-plugins/api/plugin.php`  
**Function:** `uploadImage()` (lines 482-533)

### Apply these changes:

**After line 505 (inside uploadImage function), add:**
```php
// SECURITY FIX: Validate UUID for path traversal
if (isset($inputs['uuid'])) {
    if (Text::stringContains($inputs['uuid'], DS, false) || 
        Text::stringContains($inputs['uuid'], '..', false)) {
        Log::set('Path traversal detected in uploadImage UUID', LOG_TYPE_ERROR);
        return array(
            'status' => '1',
            'message' => 'Invalid UUID.'
        );
    }
}

// SECURITY FIX: Validate filename for path traversal
$originalFilename = $_FILES['image']['name'];
if (Text::stringContains($originalFilename, DS, false) || 
    Text::stringContains($originalFilename, '..', false)) {
    Log::set('Path traversal detected in uploadImage filename: ' . $originalFilename, LOG_TYPE_ERROR);
    return array(
        'status' => '1',
        'message' => 'Invalid filename.'
    );
}

// SECURITY FIX: Validate extension BEFORE moving to temp
$fileExtension = Filesystem::extension($originalFilename);
$fileExtension = Text::lowercase($fileExtension);
if (!in_array($fileExtension, $GLOBALS['ALLOWED_IMG_EXTENSION'])) {
    return array(
        'status' => '1',
        'message' => 'File extension not allowed.'
    );
}

// SECURITY FIX: Validate MIME type BEFORE moving
$fileMimeType = Filesystem::mimeType($_FILES['image']['tmp_name']);
if ($fileMimeType === false) {
    return array(
        'status' => '1',
        'message' => 'Unable to determine file type.'
    );
}
if (!in_array($fileMimeType, $GLOBALS['ALLOWED_IMG_MIMETYPES'])) {
    return array(
        'status' => '1',
        'message' => 'File MIME type not allowed.'
    );
}

// SECURITY FIX: Sanitize filename before using
$safeFilename = basename($originalFilename);
$safeFilename = preg_replace('/[^a-zA-Z0-9._-]/', '', $safeFilename);
```

**Replace line 515:**
```php
// OLD: Filesystem::mv($_FILES['image']['tmp_name'], PATH_TMP . $_FILES['image']['name']);
// NEW:
Filesystem::mv($_FILES['image']['tmp_name'], PATH_TMP . $safeFilename);
```

**Replace line 518:**
```php
// OLD: $image = transformImage(PATH_TMP . $_FILES['image']['name'], $imageDirectory, $thumbnailDirectory);
// NEW:
$image = transformImage(PATH_TMP . $safeFilename, $imageDirectory, $thumbnailDirectory);
```

---

## HIGH: Patch for CVE-2024-ZZZZZ - SVG XSS

**File:** `bl-kernel/functions.php`  
**Function:** `transformImage()` (lines 913-945)

### Option 1: Disable SVG uploads (Recommended - Simplest)

**File:** `bl-kernel/boot/variables.php` (line 110)

```php
// OLD:
$GLOBALS['ALLOWED_IMG_EXTENSION'] = array('gif', 'png', 'jpg', 'jpeg', 'svg', 'webp');

// NEW:
$GLOBALS['ALLOWED_IMG_EXTENSION'] = array('gif', 'png', 'jpg', 'jpeg', 'webp');
```

**File:** `bl-kernel/boot/variables.php` (line 113)

```php
// OLD:
$GLOBALS['ALLOWED_IMG_MIMETYPES'] = array('image/gif', 'image/png', 'image/jpeg', 'image/svg+xml', 'image/webp');

// NEW:
$GLOBALS['ALLOWED_IMG_MIMETYPES'] = array('image/gif', 'image/png', 'image/jpeg', 'image/webp');
```

### Option 2: Implement SVG Sanitization (More Complex)

**Create new file:** `bl-kernel/helpers/svgsanitizer.class.php`

```php
<?php defined('BLUDIT') or die('Bludit CMS.');

class SvgSanitizer {
    
    private static $allowedTags = array(
        'svg', 'g', 'path', 'rect', 'circle', 'ellipse', 
        'line', 'polyline', 'polygon', 'text', 'tspan',
        'defs', 'linearGradient', 'radialGradient', 'stop',
        'pattern', 'clipPath', 'mask', 'use', 'title', 'desc'
    );
    
    private static $allowedAttributes = array(
        'xmlns', 'xmlns:xlink', 'version', 'viewBox', 'width', 'height',
        'x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'rx', 'ry',
        'd', 'points', 'fill', 'stroke', 'stroke-width', 'opacity',
        'transform', 'id', 'class', 'style'
    );
    
    private static $dangerousPatterns = array(
        '/<script[\s\S]*?<\/script>/i',
        '/on\w+\s*=/i',  // event handlers
        '/javascript:/i',
        '/<iframe/i',
        '/<embed/i',
        '/<object/i',
        '/data:text\/html/i',
    );
    
    public static function sanitize($svgContent) {
        // Check for dangerous patterns
        foreach (self::$dangerousPatterns as $pattern) {
            if (preg_match($pattern, $svgContent)) {
                Log::set('Dangerous pattern detected in SVG', LOG_TYPE_ERROR);
                return false;
            }
        }
        
        // Parse SVG with DOMDocument
        $dom = new DOMDocument();
        $dom->preserveWhiteSpace = false;
        
        // Suppress errors for malformed SVG
        libxml_use_internal_errors(true);
        $loaded = $dom->loadXML($svgContent);
        libxml_clear_errors();
        
        if (!$loaded) {
            Log::set('Failed to parse SVG', LOG_TYPE_ERROR);
            return false;
        }
        
        // Remove dangerous elements
        self::removeDangerousElements($dom);
        
        // Clean attributes
        self::cleanAttributes($dom);
        
        return $dom->saveXML();
    }
    
    private static function removeDangerousElements($dom) {
        $xpath = new DOMXPath($dom);
        
        // Remove script tags
        $scripts = $xpath->query('//script');
        foreach ($scripts as $script) {
            $script->parentNode->removeChild($script);
        }
        
        // Remove foreign objects
        $foreignObjects = $xpath->query('//foreignObject');
        foreach ($foreignObjects as $obj) {
            $obj->parentNode->removeChild($obj);
        }
        
        // Remove non-whitelisted tags
        $allElements = $xpath->query('//*');
        foreach ($allElements as $element) {
            if (!in_array($element->nodeName, self::$allowedTags)) {
                Log::set('Removing non-whitelisted SVG element: ' . $element->nodeName, LOG_TYPE_WARN);
                $element->parentNode->removeChild($element);
            }
        }
    }
    
    private static function cleanAttributes($dom) {
        $xpath = new DOMXPath($dom);
        $allElements = $xpath->query('//*');
        
        foreach ($allElements as $element) {
            $attributesToRemove = array();
            
            foreach ($element->attributes as $attr) {
                $attrName = $attr->nodeName;
                $attrValue = $attr->nodeValue;
                
                // Remove event handlers
                if (strpos($attrName, 'on') === 0) {
                    $attributesToRemove[] = $attrName;
                    continue;
                }
                
                // Remove javascript: URLs
                if (stripos($attrValue, 'javascript:') !== false) {
                    $attributesToRemove[] = $attrName;
                    continue;
                }
                
                // Check style attribute for dangerous content
                if ($attrName === 'style') {
                    if (preg_match('/(expression|behavior|binding|javascript)/i', $attrValue)) {
                        $attributesToRemove[] = $attrName;
                        continue;
                    }
                }
                
                // Remove non-whitelisted attributes
                if (!in_array($attrName, self::$allowedAttributes)) {
                    $attributesToRemove[] = $attrName;
                }
            }
            
            foreach ($attributesToRemove as $attrName) {
                $element->removeAttribute($attrName);
            }
        }
    }
    
    public static function sanitizeFile($filepath) {
        if (!file_exists($filepath)) {
            return false;
        }
        
        $svgContent = file_get_contents($filepath);
        $sanitized = self::sanitize($svgContent);
        
        if ($sanitized === false) {
            return false;
        }
        
        // Write sanitized content back
        file_put_contents($filepath, $sanitized);
        return true;
    }
}
```

**Modify:** `bl-kernel/functions.php` in `transformImage()` function

**After line 931 (before "Generate Thumbnail" comment):**
```php
// SECURITY FIX: Sanitize SVG files
if ($fileExtension == 'svg') {
    if (!SvgSanitizer::sanitizeFile($image)) {
        Log::set('SVG sanitization failed for: ' . $image, LOG_TYPE_ERROR);
        Filesystem::rmfile($image);
        return false;
    }
}
```

---

## MEDIUM: Patch for Race Condition

**File:** `bl-kernel/ajax/upload-images.php`

### Reorder validation before moving to PATH_TMP:

**Replace lines 39-91 with:**
```php
$images = array();
foreach ($_FILES['images']['name'] as $uuid => $filename) {
    // Check for errors
    if ($_FILES['images']['error'][$uuid] != 0) {
        $message = $L->g('Maximum load file size allowed:') . ' ' . ini_get('upload_max_filesize');
        Log::set($message, LOG_TYPE_ERROR);
        ajaxResponse(1, $message);
    }

    // Convert URL characters such as spaces or quotes to characters
    $filename = urldecode($filename);

    // Check path traversal on $filename
    if (Text::stringContains($filename, DS, false)) {
        $message = 'Path traversal detected.';
        Log::set($message, LOG_TYPE_ERROR);
        ajaxResponse(1, $message);
    }

    // SECURITY FIX: Check file extension BEFORE moving
    $fileExtension = Filesystem::extension($filename);
    $fileExtension = Text::lowercase($fileExtension);
    if (!in_array($fileExtension, $GLOBALS['ALLOWED_IMG_EXTENSION'])) {
        $message = $L->g('File type is not supported. Allowed types:') . ' ' . implode(', ', $GLOBALS['ALLOWED_IMG_EXTENSION']);
        Log::set($message, LOG_TYPE_ERROR);
        ajaxResponse(1, $message);
    }

    // SECURITY FIX: Check file MIME Type BEFORE moving
    $fileMimeType = Filesystem::mimeType($_FILES['images']['tmp_name'][$uuid]);
    if ($fileMimeType === false) {
        $message = 'Unable to determine file MIME type.';
        Log::set($message, LOG_TYPE_ERROR);
        ajaxResponse(1, $message);
    }
    if (!in_array($fileMimeType, $GLOBALS['ALLOWED_IMG_MIMETYPES'])) {
        $message = $L->g('File mime type is not supported. Allowed types:') . ' ' . implode(', ', $GLOBALS['ALLOWED_IMG_MIMETYPES']);
        Log::set($message, LOG_TYPE_ERROR);
        ajaxResponse(1, $message);
    }

    // SECURITY FIX: Generate safe filename before moving
    $safeFilename = Filesystem::nextFilename($filename, PATH_TMP);

    // Move from PHP tmp file to Bludit tmp directory
    Filesystem::mv($_FILES['images']['tmp_name'][$uuid], PATH_TMP . $safeFilename);

    // Transform the image and generate the thumbnail
    $image = transformImage(PATH_TMP . $safeFilename, $imageDirectory, $thumbnailDirectory);

    if ($image) {
        chmod($image, 0644);
        $filename = Filesystem::filename($image);
        array_push($images, $filename);
    } else {
        // SECURITY FIX: Clean up temp file if transformation fails
        if (file_exists(PATH_TMP . $safeFilename)) {
            Filesystem::rmfile(PATH_TMP . $safeFilename);
        }
        $message = 'Error after transformImage() function.';
        Log::set($message, LOG_TYPE_ERROR);
        ajaxResponse(1, $message);
    }
}
```

---

## MEDIUM: Patch for Logo Upload Filename Injection

**File:** `bl-kernel/ajax/logo-upload.php`

**Replace lines 44-46:**
```php
// OLD:
$filename = 'logo.'.$fileExtension;
if (Text::isNotEmpty( $site->title() )) {
    $filename = $site->title().'.'.$fileExtension;
}

// NEW: SECURITY FIX - Sanitize site title before using in filename
$filename = 'logo.'.$fileExtension;
if (Text::isNotEmpty($site->title())) {
    $safeTitle = preg_replace('/[^a-zA-Z0-9\-_]/', '', $site->title());
    $safeTitle = substr($safeTitle, 0, 100); // Limit length
    if (!empty($safeTitle)) {
        $filename = $safeTitle.'.'.$fileExtension;
    }
}
```

---

## MEDIUM: Patch for MIME Validation Bypass

**File:** `bl-kernel/ajax/upload-images.php` (lines 66-74)  
**File:** `bl-kernel/ajax/logo-upload.php` (lines 34-41)  
**File:** `bl-kernel/ajax/profile-picture-upload.php` (lines 38-46)

**Replace pattern in ALL files:**

```php
// OLD:
$fileMimeType = Filesystem::mimeType($_FILES['...']['tmp_name']);
if ($fileMimeType!==false) {
    if (!in_array($fileMimeType, $GLOBALS['ALLOWED_IMG_MIMETYPES'])) {
        // error
    }
}

// NEW: SECURITY FIX - Fail if MIME type cannot be determined
$fileMimeType = Filesystem::mimeType($_FILES['...']['tmp_name']);
if ($fileMimeType === false) {
    $message = 'Unable to determine file MIME type. Upload blocked for security.';
    Log::set($message, LOG_TYPE_ERROR);
    ajaxResponse(1, $message);
}
if (!in_array($fileMimeType, $GLOBALS['ALLOWED_IMG_MIMETYPES'])) {
    $message = $L->g('File mime type is not supported. Allowed types:').' '.implode(', ',$GLOBALS['ALLOWED_IMG_MIMETYPES']);
    Log::set($message, LOG_TYPE_ERROR);
    ajaxResponse(1, $message);
}
```

---

## MEDIUM: Patch for Symlink Protection

**File:** `bl-kernel/helpers/filesystem.class.php`

**Replace lines 69-73:**
```php
// OLD:
public static function mv($oldname, $newname)
{
    Log::set('mv ' . $oldname . ' ' . $newname, LOG_TYPE_INFO);
    return rename($oldname, $newname);
}

// NEW: SECURITY FIX - Add symlink protection
public static function mv($oldname, $newname)
{
    Log::set('mv ' . $oldname . ' ' . $newname, LOG_TYPE_INFO);
    
    // Check for symlinks if protection is enabled
    if (CHECK_SYMBOLIC_LINKS) {
        $realOld = realpath($oldname);
        if ($realOld === false) {
            Log::set('mv failed: source file does not exist or is invalid: ' . $oldname, LOG_TYPE_ERROR);
            return false;
        }
        
        if (is_link($oldname)) {
            Log::set('mv failed: source is a symlink: ' . $oldname, LOG_TYPE_ERROR);
            return false;
        }
        
        // Ensure the real path is within allowed directories
        $allowedPaths = array(PATH_UPLOADS, PATH_TMP, PATH_UPLOADS_PAGES, PATH_UPLOADS_PROFILES);
        $isAllowed = false;
        foreach ($allowedPaths as $allowedPath) {
            if (strpos($realOld, realpath($allowedPath)) === 0) {
                $isAllowed = true;
                break;
            }
        }
        
        if (!$isAllowed) {
            Log::set('mv failed: source path not in allowed directories: ' . $realOld, LOG_TYPE_ERROR);
            return false;
        }
    }
    
    return rename($oldname, $newname);
}
```

---

## MEDIUM: Fix Inconsistent File Operation

**File:** `bl-kernel/ajax/profile-picture-upload.php`

**Replace line 55:**
```php
// OLD:
rename($_FILES['profilePictureInputFile']['tmp_name'], PATH_TMP.$tmpFilename);

// NEW: SECURITY FIX - Use Filesystem::mv for consistency
Filesystem::mv($_FILES['profilePictureInputFile']['tmp_name'], PATH_TMP.$tmpFilename);
```

---

## LOW: Patch for CORS Policy

**File:** `bl-plugins/api/plugin.php`

**Add after line 16 in init() method:**
```php
// SECURITY FIX: Define allowed CORS origins
$this->dbFields['allowedOrigins'] = DOMAIN_BASE;  // Default to own domain
```

**Replace line 297 in response() method:**
```php
// OLD:
header('Access-Control-Allow-Origin: *');

// NEW: SECURITY FIX - Restrict CORS to configured origins
$allowedOrigins = explode(',', $this->getValue('allowedOrigins'));
$origin = isset($_SERVER['HTTP_ORIGIN']) ? $_SERVER['HTTP_ORIGIN'] : '';

if (in_array($origin, $allowedOrigins)) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Vary: Origin');
} elseif (in_array('*', $allowedOrigins)) {
    // Only if explicitly configured
    header('Access-Control-Allow-Origin: *');
}
```

---

## Additional Hardening Patches

### PATH_TMP .htaccess Protection

**Create file:** `bl-content/tmp/.htaccess`

```apache
# Prevent script execution in temporary upload directory
<FilesMatch "\.(php|php3|php4|php5|phtml|pl|py|jsp|asp|sh|cgi)$">
    Order Allow,Deny
    Deny from all
</FilesMatch>

# Prevent directory listing
Options -Indexes

# Additional security headers
<IfModule mod_headers.c>
    Header set X-Content-Type-Options "nosniff"
    Header set Content-Disposition "attachment"
</IfModule>
```

### Upload Directory .htaccess

**Create/update file:** `bl-content/uploads/.htaccess`

```apache
# Prevent PHP execution in upload directories
<FilesMatch "\.(php|php3|php4|php5|phtml|pl|py|jsp|asp|sh|cgi)$">
    Order Allow,Deny
    Deny from all
</FilesMatch>

# Force download of potentially dangerous files
<FilesMatch "\.(html|htm|js|svg)$">
    <IfModule mod_headers.c>
        Header set Content-Type "application/octet-stream"
        Header set X-Content-Type-Options "nosniff"
        Header set Content-Disposition "attachment"
    </IfModule>
</FilesMatch>

# Prevent directory listing
Options -Indexes
```

### Security Headers Configuration

**Add to:** `bl-kernel/boot/init.php` (after session start)

```php
// SECURITY FIX: Add security headers
if (!headers_sent()) {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('X-XSS-Protection: 1; mode=block');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    
    // Content Security Policy for admin area
    if (defined('ADMIN_URI_FILTER') && strpos($_SERVER['REQUEST_URI'], ADMIN_URI_FILTER) !== false) {
        header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self';");
    }
}
```

---

## Testing Checklist

After applying patches, test the following:

### Functional Testing
- [ ] Upload valid images (JPG, PNG, GIF, WebP)
- [ ] Upload via AJAX endpoints (media manager)
- [ ] Upload via API endpoints
- [ ] Profile picture upload
- [ ] Logo upload
- [ ] Thumbnail generation
- [ ] File size limits work correctly
- [ ] Error messages display properly

### Security Testing
- [ ] Try uploading PHP file - should be blocked
- [ ] Try uploading file with double extension (test.php.jpg) - should be sanitized
- [ ] Try path traversal in filename (../../../test.jpg) - should be blocked
- [ ] Try path traversal in UUID parameter - should be blocked
- [ ] Upload SVG with script tag - should be sanitized or blocked
- [ ] Try uploading with manipulated MIME type - should be blocked
- [ ] Verify files in PATH_TMP cannot be executed
- [ ] Verify uploaded files cannot be executed
- [ ] Test CORS policy with different origins
- [ ] Verify API requires proper authentication
- [ ] Test rate limiting (if implemented)

### Performance Testing
- [ ] Upload large files (up to limit)
- [ ] Upload multiple files simultaneously
- [ ] Verify no performance degradation from security checks

---

## Deployment Notes

1. **Backup First:** Create full backup before applying patches
2. **Test Environment:** Apply and test in staging environment first
3. **Sequential Deployment:** Deploy CRITICAL patches first, then HIGH, then others
4. **Monitor Logs:** Watch error logs after deployment for issues
5. **User Communication:** Notify users if file upload restrictions change
6. **Documentation:** Update user documentation about allowed file types
7. **Rollback Plan:** Have rollback procedure ready

---

## Configuration Recommendations

**Add to:** `bl-kernel/boot/variables.php`

```php
// SECURITY: Maximum file upload size (in bytes)
define('MAX_UPLOAD_SIZE', 50 * 1024 * 1024); // 50MB

// SECURITY: Enable strict upload validation
define('STRICT_UPLOAD_VALIDATION', true);

// SECURITY: Disable SVG uploads (recommended)
define('ALLOW_SVG_UPLOADS', false);

// SECURITY: Allowed CORS origins (comma-separated)
define('ALLOWED_ORIGINS', DOMAIN_BASE);

// SECURITY: Rate limiting for uploads (uploads per minute per user)
define('UPLOAD_RATE_LIMIT', 20);
```

---

## Maintenance Tasks

### Regular Security Tasks
1. Review upload logs weekly for suspicious patterns
2. Run security scanner on upload directories
3. Check for orphaned files in PATH_TMP
4. Audit user permissions on upload directories
5. Update allowed file types list as needed
6. Review and rotate API tokens quarterly

### Automated Cleanup Script

**Create:** `bl-kernel/admin/controllers/cleanup-temp.php`

```php
<?php defined('BLUDIT') or die('Bludit CMS.');

// Clean up temporary files older than 1 hour
$tmpFiles = Filesystem::listFiles(PATH_TMP, '*', '*', false);
$oneHourAgo = time() - 3600;

foreach ($tmpFiles as $file) {
    if (filemtime($file) < $oneHourAgo) {
        Filesystem::rmfile($file);
        Log::set('Cleaned up old temp file: ' . basename($file), LOG_TYPE_INFO);
    }
}
```

Run via cron job:
```bash
# Add to crontab
0 * * * * cd /path/to/bludit && php -r "define('BLUDIT', true); include('bl-kernel/admin/controllers/cleanup-temp.php');"
```

---

## Summary

These patches address all identified vulnerabilities in the upload module. Priority should be given to:

1. **Immediate:** CVE-2024-XXXXX (API arbitrary upload)
2. **Immediate:** CVE-2024-YYYYY (Path traversal)
3. **Urgent:** CVE-2024-ZZZZZ (SVG XSS)
4. **High Priority:** Race condition and MIME validation
5. **Normal Priority:** All other patches and hardening

Total estimated effort: 8-16 hours for implementation and testing.
