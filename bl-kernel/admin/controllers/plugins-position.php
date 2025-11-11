<?php defined('BLUDIT') or die('Bludit CMS.');

// ============================================================================
// Check role
// ============================================================================

checkRole(array('admin'));

// ============================================================================
// Functions
// ============================================================================

// ============================================================================
// Main before POST
// ============================================================================
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    // SECURITY FIX: Validate plugin class names before processing
    $pluginList = explode(',', $_POST['plugin-list']);
    $validatedList = array();
    
    foreach ($pluginList as $pluginClass) {
        // Only allow alphanumeric characters and underscores in plugin class names
        if (preg_match('/^[a-zA-Z0-9_]+$/', $pluginClass)) {
            array_push($validatedList, $pluginClass);
        } else {
            Log::set('Invalid plugin class name rejected: ' . $pluginClass, LOG_TYPE_ERROR);
        }
    }
    
    changePluginsPosition($validatedList);
    Redirect::page('plugins-position');
}
// ============================================================================
// POST Method
// ============================================================================

// ============================================================================
// Main after POST
// ============================================================================

// Title of the page
$layout['title'] .= ' - '.$L->g('Plugins');