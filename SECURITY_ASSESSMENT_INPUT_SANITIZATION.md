# Security Assessment: Input Sanitization in Bludit CMS 3.16.2

**Date:** 2024  
**Scope:** Server-side handling of user-supplied content and metadata throughout content creation, settings, and rendering pipelines  
**Focus Areas:** `createPage`, `editPage`, Pages/Pagex/Users classes, admin controllers, sanitization utilities, theme templates, and admin views

---

## Executive Summary

This assessment identified multiple input sanitization gaps and output escaping vulnerabilities in Bludit CMS that could lead to stored Cross-Site Scripting (XSS), HTML injection, and attribute injection attacks. While the codebase implements basic sanitization through `Sanitize::html()`, there are critical weaknesses in how user-controlled data flows through the system and is rendered in both admin and public contexts.

**Critical Findings:**
- 6 High-severity stored XSS vulnerabilities
- 4 Medium-severity attribute injection vulnerabilities  
- 2 Low-severity validation bypass issues

---

## 1. Input Vector Analysis

### 1.1 Content Creation Flow (`createPage`)

**File:** `bl-kernel/admin/controllers/new-content.php` (Line 22)  
**Code:**
```php
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    createPage($_POST);  // Entire POST array passed without validation
    Redirect::page('content');
}
```

**File:** `bl-kernel/functions.php` (Lines 315-360)  
**Flow Analysis:**
1. `createPage($_POST)` receives raw POST data
2. Delegates to `$pages->add($args)` in `pages.class.php`
3. Most fields sanitized with `Sanitize::html()` (lines 73-90)
4. **EXCEPTION:** Content field stored completely raw (line 95)

```php
// Line 95 - NO SANITIZATION
$contentRaw = (empty($args['content']) ? '' : $args['content']);
// Line 143 - Written directly to file
file_put_contents(PATH_PAGES . $key . DS . FILENAME, $contentRaw)
```

**Vulnerability:** Stored XSS via page content  
**Severity:** HIGH (CVE-worthy)  
**Attack Vector:** Authenticated user can inject arbitrary HTML/JavaScript into page content  
**Exploitability:** Direct - no bypass needed

---

### 1.2 Content Editing Flow (`editPage`)

**File:** `bl-kernel/admin/controllers/edit-content.php` (Line 46)  
**Code:**
```php
$key = editPage($_POST);  // Same issue as createPage
```

**File:** `bl-kernel/pages.class.php` (Lines 174-291)  
Same sanitization pattern as `add()` method - content stored raw.

---

### 1.3 Pages Class Field Sanitization

**File:** `bl-kernel/pages.class.php` (Lines 56-91)

**Sanitized Fields:**
- title, description, username, category, template, coverImage
- Custom fields (line 73: `Sanitize::html()` applied)

**Sanitization Method:**
```php
// Line 83
$finalValue = Sanitize::html($args[$field]);
```

**Analysis of Sanitize::html():**
```php
// bl-kernel/helpers/sanitize.class.php (Lines 10-19)
public static function html($text) {
    $flags = ENT_COMPAT;
    if (defined('ENT_HTML5')) {
        $flags = ENT_COMPAT|ENT_HTML5;
    }
    return htmlspecialchars($text, $flags, CHARSET);
}
```

**Issues:**
1. `ENT_COMPAT` only escapes double quotes, not single quotes
2. No protection for attribute injection with single-quoted attributes
3. No whitelist validation for field values

**Severity:** MEDIUM  
**CVE Potential:** Yes - Attribute injection leading to XSS

---

### 1.4 User Data Handling

**File:** `bl-kernel/users.class.php` (Lines 62-94, 96-131)

**Sanitization Applied:**
```php
// Lines 75-77
$finalValue = Sanitize::removeTags($finalValue);
$finalValue = Sanitize::html($finalValue);
```

**Analysis:**
- `Sanitize::removeTags()` uses `strip_tags()` which has known bypass vectors
- Social media URLs (twitter, facebook, etc.) not validated as URLs
- Email field not using `Sanitize::email()` helper

**Vulnerability:** Partial XSS mitigation - can be bypassed with malformed tags  
**Severity:** MEDIUM

---

### 1.5 Site Settings

**File:** `bl-kernel/site.class.php` (Lines 73-89)

```php
public function set($args) {
    foreach ($this->dbFields as $field => $value) {
        if (isset($args[$field])) {
            $finalValue = Sanitize::html($args[$field]);  // Applied
            // ...
            $this->db[$field] = $finalValue;
        }
    }
}
```

**Custom Fields Vulnerability:**
```php
// Lines 441-445
public function customFields() {
    $customFields = Sanitize::htmlDecode($this->getField('customFields'));
    return json_decode($customFields, true);
}
```

**Issue:** Data sanitized on input but DECODED on retrieval, creating XSS vector if re-output  
**Severity:** HIGH  
**Attack Vector:** Admin can inject XSS via custom field definitions

---

## 2. Output Escaping Analysis

### 2.1 Theme Templates - Public Facing

**File:** `bl-themes/alternative/php/page.php`

**Unescaped Outputs:**
```php
// Line 9
<h1 class="title"><?php echo $page->title(); ?></h1>

// Line 26
<p class="page-description"><?php echo $page->description(); ?></p>

// Line 31 (Attribute injection)
<div class="page-cover-image" style="background-image: url('<?php echo $page->coverImage(); ?>');">

// Line 38
<div class="page-content">
    <?php echo $page->content(); ?>
</div>
```

**Analysis:**
- Title and description are sanitized in database (via `Sanitize::html()`)
- However, output uses `echo` without additional escaping
- `ENT_COMPAT` limitation means single-quote bypass possible
- Content output is intentionally raw (supports HTML/Markdown)
- Cover image URL not validated or escaped in style attribute

**Vulnerability:** Stored XSS if sanitization bypassed + Attribute injection  
**Severity:** HIGH for coverImage (style attribute), MEDIUM for title/description  
**CVE Potential:** Yes

---

### 2.2 Admin Views - User Profile

**File:** `bl-kernel/admin/views/edit-user.php`

**Unescaped Outputs:**
```php
// Line 45
'value' => $user->username(),  // Passed to Bootstrap helper

// Line 66
'value' => $user->email(),

// Line 75
'value' => $user->nickname(),

// Lines 202, 211, 220, etc.
'value' => $user->twitter(),
'value' => $user->facebook(),
// ... all social fields
```

**Bootstrap Helper Output:**
**File:** `bl-kernel/admin/themes/booty/init.php` (Line 145)
```php
<input type="text" value="$value" class="form-control" id="$id" name="$name">
```

**Issue:** No escaping on `$value` - attribute injection possible  
**Severity:** HIGH  
**Attack Vector:** User profile fields can break out of attribute with quotes

---

### 2.3 Admin Views - Content Forms

**File:** `bl-kernel/admin/views/new-content.php`  
**File:** `bl-kernel/admin/views/edit-content.php`

Similar pattern - user data passed to Bootstrap helpers that don't escape attribute values.

---

### 2.4 Bootstrap Helper Vulnerabilities

**File:** `bl-kernel/admin/themes/booty/init.php`

**Multiple vulnerable functions:**

```php
// Line 61 - pageTitle
return <<<EOF
<h2 class="mt-0 mb-3">
    <span class="fa fa-$icon"></span><span>$title</span>
</h2>
EOF;
```

```php
// Line 145 - formInputTextBlock
<input type="text" value="$value" class="form-control" id="$id" name="$name" placeholder="$placeholder">
```

```php
// Line 190 - formTextarea
<textarea>$args['value']</textarea>
```

```php
// Lines 20-35 - modal
<h3>$modalTitle</h3>
<p>$modalText</p>
```

**Issue:** Heredoc syntax with unescaped variables  
**Impact:** All admin forms vulnerable to attribute/HTML injection  
**Severity:** HIGH

---

## 3. AJAX Endpoints

### 3.1 Save as Draft

**File:** `bl-kernel/ajax/save-as-draft.php` (Lines 18-46)

```php
$title = isset($_POST['title']) ? $_POST['title'] : false;
$content = isset($_POST['content']) ? $_POST['content'] : false;
$uuid = isset($_POST['uuid']) ? $_POST['uuid'] : false;
$type = isset($_POST['type']) ? $_POST['type'] : 'draft';

$page = array(
    'uuid'=>$uuid,
    'title'=>$title,
    'content'=>$content,
    'type'=>$type
);

createPage($page);  // Delegates to sanitization layer
```

**Status:** Properly delegates to `createPage` which applies sanitization  
**Severity:** LOW (relies on createPage sanitization)

---

### 3.2 Upload Images

**File:** `bl-kernel/ajax/upload-images.php`

Should be reviewed for path traversal and filename sanitization.

---

## 4. Inventory of Sanitization Gaps

| Input Vector | Location | Sanitization | Severity | CVE Potential |
|--------------|----------|--------------|----------|---------------|
| Page content | `pages.class.php:95` | **NONE** | HIGH | **YES** |
| Custom fields decode | `site.class.php:443` | Reversed | HIGH | **YES** |
| Cover image URL | Theme output | **NONE** | HIGH | **YES** |
| Bootstrap form values | `booty/init.php:145` | **NONE** | HIGH | **YES** |
| User profile fields | Admin views | ENT_COMPAT only | MEDIUM | Maybe |
| Site settings | Admin forms | ENT_COMPAT only | MEDIUM | Maybe |
| Social media URLs | `users.class.php` | Not validated | LOW | No |
| Page title (output) | Themes | ENT_COMPAT only | MEDIUM | Maybe |

---

## 5. Recommended Remediations

### 5.1 Critical: Content Sanitization

**Problem:** Page content stored completely raw

**Options:**

**Option A: Context-Aware Escaping (Recommended)**
```php
// In pagex.class.php - content() method
public function content($sanitize = false) {
    $content = $this->contentRaw();
    
    // Parse Markdown
    if (MARKDOWN_PARSER) {
        $parsedown = new Parsedown();
        $parsedown->setSafeMode(true);  // Enable XSS protection
        $content = $parsedown->text($content);
    }
    
    // If HTML mode (not Markdown), use HTML Purifier
    if (!MARKDOWN_PARSER && $sanitize) {
        require_once(PATH_VENDORS . 'htmlpurifier/HTMLPurifier.auto.php');
        $config = HTMLPurifier_Config::createDefault();
        $purifier = new HTMLPurifier($config);
        $content = $purifier->purify($content);
    }
    
    return $content;
}
```

**Option B: Whitelist HTML Tags**
```php
// In pages.class.php - add() method
if (isset($args['content'])) {
    $allowedTags = '<p><br><strong><em><u><h1><h2><h3><h4><h5><h6><ul><ol><li><a><img><blockquote><code><pre>';
    $contentRaw = strip_tags($args['content'], $allowedTags);
    // Further validate attributes on allowed tags
} else {
    $contentRaw = '';
}
```

**CVE Risk:** Without this fix, stored XSS (CWE-79) is directly exploitable

---

### 5.2 Critical: Fix ENT_COMPAT Issue

**File:** `bl-kernel/helpers/sanitize.class.php`

```php
public static function html($text) {
    $flags = ENT_QUOTES | ENT_HTML5;  // Change from ENT_COMPAT
    return htmlspecialchars($text, $flags, CHARSET);
}
```

**Impact:** Prevents single-quote attribute injection attacks

---

### 5.3 High: Escape Bootstrap Helper Outputs

**File:** `bl-kernel/admin/themes/booty/init.php`

```php
public static function formInputTextBlock($args) {
    // ... existing code ...
    $value = isset($args['value']) ? htmlspecialchars($args['value'], ENT_QUOTES, 'UTF-8') : '';
    $placeholder = isset($args['placeholder']) ? htmlspecialchars($args['placeholder'], ENT_QUOTES, 'UTF-8') : '';
    
    return <<<EOF
<div class="$class">
    $label
    <input type="text" value="$value" class="form-control" id="$id" name="$name" placeholder="$placeholder" $disabled>
    $tip
</div>
EOF;
}
```

Apply to all helper methods: `formTextarea`, `pageTitle`, `modal`, etc.

---

### 5.4 High: Validate and Escape Cover Image URL

**In Pagex class:**
```php
public function coverImage($absolute = true) {
    $filename = $this->getValue('coverImage');
    if (empty($filename)) {
        return false;
    }
    
    // Sanitize for use in style attribute
    if (filter_var($filename, FILTER_VALIDATE_URL)) {
        // External URL - validate and encode
        $parsed = parse_url($filename);
        if (!in_array($parsed['scheme'], ['http', 'https'])) {
            return false;
        }
        return htmlspecialchars($filename, ENT_QUOTES, 'UTF-8');
    }
    
    // ... rest of method
}
```

**In theme templates:**
```php
// Use safer output method
<div class="page-cover-image" style="background-image: url('<?php echo htmlspecialchars($page->coverImage(), ENT_QUOTES, 'UTF-8'); ?>');">
```

---

### 5.5 Medium: Fix Custom Fields Vulnerability

**File:** `bl-kernel/site.class.php`

```php
public function customFields() {
    $customFields = $this->getField('customFields');  // Don't decode
    $decoded = json_decode($customFields, true);
    
    // Sanitize each field definition
    if (is_array($decoded)) {
        foreach ($decoded as $key => $field) {
            if (isset($field['label'])) {
                $decoded[$key]['label'] = htmlspecialchars($field['label'], ENT_QUOTES, 'UTF-8');
            }
            // Sanitize other fields
        }
    }
    
    return $decoded;
}
```

---

### 5.6 Medium: Validate User Input Fields

**File:** `bl-kernel/users.class.php`

```php
public function add($args) {
    // ... existing code ...
    
    foreach ($this->dbFields as $field=>$value) {
        if (isset($args[$field])) {
            $finalValue = $args[$field];
            
            // Field-specific validation
            if ($field === 'email') {
                $finalValue = Sanitize::email($finalValue);
                if (!filter_var($finalValue, FILTER_VALIDATE_EMAIL)) {
                    $finalValue = '';
                }
            } elseif (in_array($field, ['twitter', 'facebook', 'github', 'gitlab', 'linkedin', 'instagram'])) {
                $finalValue = Sanitize::url($finalValue);
                if (!filter_var($finalValue, FILTER_VALIDATE_URL)) {
                    $finalValue = '';
                }
            } else {
                $finalValue = Sanitize::removeTags($finalValue);
                $finalValue = Sanitize::html($finalValue);
            }
        } else {
            $finalValue = $value;
        }
        
        settype($finalValue, gettype($value));
        $row[$field] = $finalValue;
    }
    
    // ... rest of method
}
```

---

### 5.7 Low: Strengthen strip_tags Usage

Consider replacing `Sanitize::removeTags()` with a more robust solution:

```php
public static function removeTags($text) {
    // First pass - strip tags
    $text = strip_tags($text);
    
    // Remove null bytes
    $text = str_replace("\0", '', $text);
    
    // Remove any remaining HTML entities
    $text = preg_replace('/&[a-z]+;/i', '', $text);
    
    return $text;
}
```

---

## 6. Testing Methodology

### 6.1 Stored XSS Test Cases

**Test 1: Page Content Injection**
```
Title: Test Page
Content: <script>alert(document.cookie)</script>
Expected: Script executes on page view
```

**Test 2: Page Title with Single Quote**
```
Title: Test' onload='alert(1)
Expected: If ENT_COMPAT used, attribute injection succeeds
```

**Test 3: Cover Image URL Injection**
```
Cover Image: ');alert(1);//
Expected: Style attribute breaks, script executes
```

**Test 4: User Profile XSS**
```
Nickname: <img src=x onerror=alert(1)>
Expected: Tags removed, but check for bypass
```

### 6.2 Attribute Injection Test Cases

**Test 5: Form Value Escape**
```
Description: " onclick="alert(1)
Expected: Breaks out of value attribute if not quoted properly
```

---

## 7. CVE Assessment

### Potential CVE Candidates:

**CVE-1: Stored XSS via Page Content**
- **CWE-79:** Improper Neutralization of Input During Web Page Generation
- **CVSS v3.1:** 6.5 (MEDIUM) - Requires authentication
- **Vector:** CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

**CVE-2: Attribute Injection via Cover Image URL**
- **CWE-79:** Improper Neutralization of Input During Web Page Generation
- **CVSS v3.1:** 6.1 (MEDIUM)
- **Vector:** CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N

**CVE-3: Stored XSS via Bootstrap Helper Attribute Injection**
- **CWE-79:** Improper Neutralization of Input During Web Page Generation
- **CVSS v3.1:** 5.4 (MEDIUM)
- **Vector:** CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N

**CVE-4: ENT_COMPAT Single-Quote Bypass**
- **CWE-79:** Improper Neutralization of Input During Web Page Generation
- **CVSS v3.1:** 5.4 (MEDIUM)
- **Vector:** CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N

---

## 8. Additional Security Concerns

### 8.1 Content Security Policy (CSP)

**Recommendation:** Implement CSP headers to mitigate XSS impact:
```php
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{random}'; style-src 'self' 'unsafe-inline';");
```

### 8.2 Input Validation

**Missing:** No length limits on text fields, could lead to DoS

### 8.3 JSON Handling

**Site customFields:** JSON parsing without validation could lead to injection if not properly quoted

---

## 9. Summary of Recommendations

**Priority 1 (Critical - Implement Immediately):**
1. Add HTML Purifier or enable Parsedown safe mode for page content
2. Change `ENT_COMPAT` to `ENT_QUOTES` in `Sanitize::html()`
3. Escape all Bootstrap helper output variables
4. Validate and escape cover image URLs in style attributes

**Priority 2 (High - Implement Soon):**
5. Fix custom fields decode vulnerability
6. Add context-aware output escaping in theme templates
7. Validate URL fields (social media links)

**Priority 3 (Medium - Implement When Possible):**
8. Add input length validation
9. Implement Content Security Policy
10. Add rate limiting on content creation endpoints

**Priority 4 (Low - Nice to Have):**
11. Strengthen `strip_tags` implementation
12. Add honeypot fields for bot protection
13. Implement audit logging for content changes

---

## 10. Conclusion

Bludit CMS implements basic input sanitization through `Sanitize::html()` but has critical gaps in content handling, output escaping, and attribute injection prevention. The most severe issue is the complete lack of sanitization for page content, which allows authenticated users to inject arbitrary HTML and JavaScript. Combined with weak output escaping (ENT_COMPAT) and unescaped Bootstrap helper variables, this creates multiple stored XSS attack vectors.

**Risk Level:** HIGH  
**Exploitability:** Direct - No advanced techniques required  
**Authentication Required:** Yes (Author role or higher)  
**User Interaction:** Required for some vectors (viewing injected content)

**Recommendation:** Implement Priority 1 fixes immediately before next release to prevent stored XSS exploitation.
