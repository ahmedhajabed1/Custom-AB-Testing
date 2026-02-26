<?php
/**
 * Plugin Name: Custom A/B Testing System
 * Plugin URI: https://yourdomain.com
 * Description: A comprehensive, free A/B testing system for WordPress with full GA4/GTM integration. 
 *              Tracks visitors, button clicks, page performance, scroll depth, UX metrics, and SEO signals.
 * Version: 1.6.0
 * Author: Ahmad Haj Abed
 * License: GPL v2 or later
 * Text Domain: custom-ab-testing
 * Requires at least: 5.8
 * Requires PHP: 7.4
 */

// SECURITY: Block direct file access
if ( ! defined( 'ABSPATH' ) ) {
    http_response_code( 403 );
    exit( 'Direct access forbidden.' );
}
if ( ! function_exists( 'add_action' ) ) {
    exit( 'This file cannot be called directly.' );
}

define( 'CAB_VERSION', '1.5.0' );
define( 'CAB_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'CAB_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'CAB_MAX_EXPERIMENTS', 50 );
define( 'CAB_MAX_EVENT_LOG', 500 );
define( 'CAB_MAX_INPUT_LENGTH', 200 );
define( 'CAB_RATE_LIMIT_WINDOW', 60 );
define( 'CAB_RATE_LIMIT_MAX_REQUESTS', 30 );
define( 'CAB_COOKIE_EXPIRY_DAYS', 30 );

// =============================================================================
// SECURITY HELPER CLASS
// =============================================================================
class CAB_Security {
    public static function sanitize_ga4_id( $value ) {
        $value = sanitize_text_field( $value );
        if ( $value === '' ) return '';
        if ( ! preg_match( '/^G-[A-Za-z0-9]{6,12}$/', $value ) ) {
            add_settings_error( 'cab_ga4_measurement_id', 'invalid_ga4', 'Invalid GA4 Measurement ID format. Expected: G-XXXXXXXXXX' );
            return get_option( 'cab_ga4_measurement_id', '' );
        }
        return $value;
    }
    public static function sanitize_gtm_id( $value ) {
        $value = sanitize_text_field( $value );
        if ( $value === '' ) return '';
        if ( ! preg_match( '/^GTM-[A-Za-z0-9]{4,10}$/', $value ) ) {
            add_settings_error( 'cab_gtm_container_id', 'invalid_gtm', 'Invalid GTM Container ID format. Expected: GTM-XXXXXXX' );
            return get_option( 'cab_gtm_container_id', '' );
        }
        return $value;
    }
    public static function sanitize_tracking_method( $value ) {
        return in_array( $value, [ 'gtm', 'gtag' ], true ) ? $value : 'gtm';
    }
    public static function sanitize_traffic_split( $value ) {
        return max( 1, min( 99, intval( $value ) ) );
    }
    public static function sanitize_page_id( $value ) {
        $value = intval( $value );
        if ( $value === 0 ) return '';
        $post = get_post( $value );
        if ( ! $post || $post->post_type !== 'page' || $post->post_status !== 'publish' ) return '';
        return $value;
    }
    public static function validate_variant_cookie( $value ) {
        return in_array( $value, [ 'A', 'B' ], true ) ? $value : null;
    }
    public static function validate_experiment_id( $id ) {
        return preg_match( '/^exp_[a-f0-9\-]{36}$/', $id ) ? $id : null;
    }
    public static function is_rate_limited( $action = 'track' ) {
        $ip_hash = wp_hash( self::get_client_ip() . $action );
        $key = 'cab_rl_' . substr( $ip_hash, 0, 32 );
        $current = get_transient( $key );
        if ( $current === false ) { set_transient( $key, 1, CAB_RATE_LIMIT_WINDOW ); return false; }
        if ( intval( $current ) >= CAB_RATE_LIMIT_MAX_REQUESTS ) return true;
        set_transient( $key, intval( $current ) + 1, CAB_RATE_LIMIT_WINDOW );
        return false;
    }
    public static function get_client_ip() {
        return isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
    }
    public static function validate_origin() {
        $origin = isset( $_SERVER['HTTP_ORIGIN'] ) ? sanitize_url( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : '';
        $referer = isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_url( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
        $site_host = wp_parse_url( home_url(), PHP_URL_HOST );
        $o_host = $origin ? wp_parse_url( $origin, PHP_URL_HOST ) : '';
        $r_host = $referer ? wp_parse_url( $referer, PHP_URL_HOST ) : '';
        return ( $o_host === $site_host || $r_host === $site_host );
    }
    public static function sanitize_limited_text( $value, $max = CAB_MAX_INPUT_LENGTH ) {
        return mb_substr( sanitize_text_field( $value ), 0, $max );
    }
    public static function sanitize_goals( $goals ) {
        $allowed = ['button_click','form_submit','scroll_depth','time_on_page','outbound_click','video_play','purchase','signup',
            'add_to_cart','begin_checkout','ecom_purchase','cart_abandonment','product_view','revenue_per_variant'];
        if ( ! is_array( $goals ) ) return [];
        return array_values( array_intersect( array_map( 'sanitize_text_field', $goals ), $allowed ) );
    }
    public static function sanitize_test_type( $type ) {
        return in_array( sanitize_text_field( $type ), [ 'redirect', 'element' ], true ) ? sanitize_text_field( $type ) : 'redirect';
    }
    public static function validate_redirect_url( $url ) {
        if ( empty( $url ) ) return false;
        return wp_parse_url( $url, PHP_URL_HOST ) === wp_parse_url( home_url(), PHP_URL_HOST );
    }
    public static function add_security_headers() {
        if ( ! headers_sent() ) {
            header( 'X-Content-Type-Options: nosniff' );
            header( 'X-Frame-Options: DENY' );
        }
    }

    /**
     * Detect if GTM4WP plugin is active and injecting GTM
     */
    public static function is_gtm4wp_active() {
        // Check for GTM4WP (by Thomas Geiger) — most popular GTM plugin
        if ( defined( 'GTM4WP_VERSION' ) ) return true;
        // Check for other common GTM plugins
        if ( class_exists( 'GTM4WP' ) || function_exists( 'gtm4wp_the_gtm_tag' ) ) return true;
        // Check if plugin file is active
        if ( function_exists( 'is_plugin_active' ) ) {
            if ( is_plugin_active( 'duracelltomi-google-tag-manager/duracelltomi-google-tag-manager-for-wordpress.php' ) ) return true;
            if ( is_plugin_active( 'google-tag-manager/google-tag-manager.php' ) ) return true;
        }
        return false;
    }

    /**
     * Detect if WooCommerce is active
     */
    public static function is_woocommerce_active() {
        return class_exists( 'WooCommerce' ) || function_exists( 'WC' );
    }
}

// =============================================================================
// 1. ADMIN SETTINGS PAGE
// =============================================================================
class CAB_Admin {
    public function __construct() {
        add_action( 'admin_menu', [ $this, 'add_admin_menu' ] );
        add_action( 'admin_init', [ $this, 'register_settings' ] );
        add_action( 'admin_enqueue_scripts', [ $this, 'admin_assets' ] );
    }
    public function add_admin_menu() {
        add_menu_page( 'A/B Testing System', 'A/B Testing', 'manage_options', 'cab-testing', [ $this, 'render_dashboard' ], 'dashicons-chart-bar', 30 );
        add_submenu_page( 'cab-testing', 'Experiments', 'Experiments', 'manage_options', 'cab-experiments', [ $this, 'render_experiments' ] );
        add_submenu_page( 'cab-testing', 'Analytics', 'Analytics', 'manage_options', 'cab-analytics', [ $this, 'render_analytics' ] );
        add_submenu_page( 'cab-testing', 'GTM Generator', 'GTM Generator', 'manage_options', 'cab-gtm-generator', [ $this, 'render_gtm_generator' ] );
        add_submenu_page( 'cab-testing', 'Settings', 'Settings', 'manage_options', 'cab-settings', [ $this, 'render_settings' ] );
    }
    public function register_settings() {
        register_setting( 'cab_settings_group', 'cab_ga4_measurement_id', [ 'sanitize_callback' => ['CAB_Security','sanitize_ga4_id'], 'default' => '' ] );
        register_setting( 'cab_settings_group', 'cab_gtm_container_id', [ 'sanitize_callback' => ['CAB_Security','sanitize_gtm_id'], 'default' => '' ] );
        register_setting( 'cab_settings_group', 'cab_tracking_method', [ 'sanitize_callback' => ['CAB_Security','sanitize_tracking_method'], 'default' => 'gtm' ] );
        register_setting( 'cab_settings_group', 'cab_homepage_id', [ 'sanitize_callback' => ['CAB_Security','sanitize_page_id'], 'default' => '' ] );
        register_setting( 'cab_settings_group', 'cab_testpage_id', [ 'sanitize_callback' => ['CAB_Security','sanitize_page_id'], 'default' => '' ] );
        register_setting( 'cab_settings_group', 'cab_traffic_split', [ 'sanitize_callback' => ['CAB_Security','sanitize_traffic_split'], 'default' => 50 ] );
    }
    public function admin_assets( $hook ) {
        if ( strpos( $hook, 'cab-' ) === false ) return;
        wp_enqueue_style( 'cab-admin', CAB_PLUGIN_URL . 'assets/css/admin.css', [], CAB_VERSION );
        wp_enqueue_script( 'cab-admin', CAB_PLUGIN_URL . 'assets/js/admin.js', [ 'jquery' ], CAB_VERSION, true );
    }
    public function render_dashboard() {
        if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Insufficient permissions.' ); }
        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) $experiments = [];
        ?>
        <div class="wrap cab-wrap">
            <h1><?php esc_html_e( 'A/B Testing Dashboard', 'custom-ab-testing' ); ?></h1>
            <div class="cab-dashboard-grid">
                <div class="cab-card"><h2>Active Experiments</h2><p class="cab-big-number"><?php echo intval( count( array_filter( $experiments, function($e) { return isset($e['status']) && $e['status']==='running'; } ) ) ); ?></p></div>
                <div class="cab-card"><h2>Total Experiments</h2><p class="cab-big-number"><?php echo intval( count( $experiments ) ); ?></p></div>
                <div class="cab-card"><h2>Setup Status</h2><ul>
                    <li><?php echo get_option('cab_ga4_measurement_id') ? '✅' : '❌'; ?> GA4 Measurement ID</li>
                    <li><?php echo get_option('cab_gtm_container_id') || CAB_Security::is_gtm4wp_active() ? '✅' : '❌'; ?> GTM Container ID</li>
                    <li><?php echo get_option('cab_homepage_id') ? '✅' : '❌'; ?> Homepage Selected</li>
                    <li><?php echo get_option('cab_testpage_id') ? '✅' : '❌'; ?> Test Page Selected</li>
                </ul>
                <h3 style="margin-top:12px;">Plugin Compatibility</h3><ul>
                    <li><?php echo CAB_Security::is_gtm4wp_active() ? '✅ GTM4WP detected — using its GTM container (no duplicate injection)' : 'ℹ️ GTM4WP not detected — using our own GTM snippet'; ?></li>
                    <li><?php echo CAB_Security::is_woocommerce_active() ? '✅ WooCommerce detected — ecommerce A/B tracking active' : 'ℹ️ WooCommerce not detected — ecommerce tracking disabled'; ?></li>
                    <?php if ( CAB_Security::is_woocommerce_active() ): ?>
                    <li>✅ Tracks: add_to_cart, begin_checkout, purchase per variant</li>
                    <li>✅ Revenue attribution per A/B variant</li>
                    <li>✅ Cart abandonment per variant</li>
                    <?php endif; ?>
                </ul></div>
                <div class="cab-card"><h2>Security Status</h2><ul>
                    <li>✅ Regex-validated GA4/GTM IDs (no script injection)</li>
                    <li>✅ CSRF nonce on all forms</li>
                    <li>✅ XSS — all outputs escaped</li>
                    <li>✅ REST API rate limiting (<?php echo intval(CAB_RATE_LIMIT_MAX_REQUESTS); ?> req/<?php echo intval(CAB_RATE_LIMIT_WINDOW); ?>s per IP)</li>
                    <li>✅ Origin/referer validation on tracking API</li>
                    <li>✅ Open redirect prevention (same-domain only)</li>
                    <li>✅ Cookie value whitelisting + SameSite</li>
                    <li>✅ Directory listing protection</li>
                    <li>✅ Cache-compatible client-side splitting (NitroPack, WP Rocket, LiteSpeed, Cloudflare)</li>
                    <li>✅ Capability checks on all admin pages</li>
                    <li>✅ IP hashing (no raw IPs stored)</li>
                    <li>✅ JSON_HEX_TAG on all JSON output (prevents script injection)</li>
                    <li>✅ Content-Type enforcement on REST</li>
                    <li>✅ WP REST nonce verification</li>
                    <li>✅ Experiment count hard cap (<?php echo intval(CAB_MAX_EXPERIMENTS); ?>)</li>
                    <li>✅ Input length limits (<?php echo intval(CAB_MAX_INPUT_LENGTH); ?> chars)</li>
                    <li>✅ Logged-in users exempt from redirects</li>
                    <li>✅ Clean uninstall (all data removed)</li>
                </ul></div>
            </div>
            <div class="cab-card" style="margin-top:20px;"><h2>GA4 Exploration Report Setup</h2><p>To view A/B test results in GA4:</p><ol>
                <li>Go to GA4 → <strong>Explore</strong> → Create <strong>Blank</strong> exploration</li>
                <li>Add Dimensions: <code>experiment_name</code>, <code>experiment_variant</code></li>
                <li>Add Metrics: Total users, Engagement rate, Bounce rate, Conversions</li>
                <li>Drag experiment_name to Rows, experiment_variant to Columns</li>
            </ol></div>
            <div class="cab-card" style="margin-top:20px;"><h2>🔍 How to Test Your Experiments</h2>
                <div style="padding:12px;background:#d1ecf1;border-left:4px solid #0c5460;margin-bottom:12px;">
                    <strong>🚀 Cache-Compatible Architecture:</strong> This plugin works with NitroPack, WP Rocket, LiteSpeed, and Cloudflare. Both Page A and Page B are fully cached and optimized. The A/B split happens client-side via inline JS that's part of the cached HTML. <strong>After creating or modifying an experiment, purge your cache once</strong> so the inline splitter is included in the new cached version.
                </div>
                <p style="color:#d63638;"><strong>❌ Tools that WON'T work:</strong> GeoPeeker, Google Cache, PageSpeed Insights, GTmetrix, web archive tools — these use bot user agents that our plugin blocks to protect your SEO.</p>
                <p style="color:#00a32a;"><strong>✅ How to test correctly:</strong></p>
                <ol>
                    <li><strong>Purge cache first</strong> — After creating/editing an experiment, go to NitroPack (or your caching plugin) and purge the cache for your experiment pages so the inline splitter JS gets cached.</li>
                    <li><strong>Use Preview Links</strong> — Go to <strong>Experiments</strong> tab and click the <strong>👁 A</strong> / <strong>👁 B</strong> buttons. These bypass all security checks and force a specific variant.</li>
                    <li><strong>Incognito Window</strong> — Open an incognito/private window (you won't be logged in). Visit the control page. Refresh multiple times — roughly half should redirect to variant B.</li>
                    <li><strong>Different Devices</strong> — Send the preview links to your phone, a colleague, or use BrowserStack/LambdaTest.</li>
                    <li><strong>GTM Preview Mode</strong> — In Google Tag Manager, use Preview mode to see the <code>dataLayer</code> pushes in real-time.</li>
                    <li><strong>GA4 DebugView</strong> — Enable debug mode in GA4 to see events as they fire, with <code>experiment_variant</code> attached.</li>
                </ol>
                <p>Preview links and their secret key can be managed under <strong>Settings → Preview & QA Testing</strong>.</p>
            </div>
        </div>
        <?php
    }
    public function render_experiments() {
        if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Insufficient permissions.' ); }
        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) $experiments = [];
        if ( isset( $_POST['cab_experiment_action'] ) ) {
            if ( ! check_admin_referer( 'cab_experiment_nonce' ) ) { wp_die( 'Security check failed.' ); }
            if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Insufficient permissions.' ); }
            $action = sanitize_text_field( wp_unslash( $_POST['cab_experiment_action'] ) );
            if ( $action === 'create' ) {
                if ( count( $experiments ) >= CAB_MAX_EXPERIMENTS ) {
                    add_settings_error( 'cab_experiments', 'max', 'Max experiments reached.' );
                } else {
                    $name   = isset($_POST['exp_name']) ? CAB_Security::sanitize_limited_text( wp_unslash($_POST['exp_name']) ) : '';
                    $page_a = isset($_POST['exp_page_a']) ? intval($_POST['exp_page_a']) : 0;
                    $page_b = isset($_POST['exp_page_b']) ? intval($_POST['exp_page_b']) : 0;
                    $split  = isset($_POST['exp_split']) ? CAB_Security::sanitize_traffic_split($_POST['exp_split']) : 50;
                    $goals  = isset($_POST['exp_goals']) ? CAB_Security::sanitize_goals( wp_unslash($_POST['exp_goals']) ) : [];
                    $type   = isset($_POST['exp_type']) ? CAB_Security::sanitize_test_type( wp_unslash($_POST['exp_type']) ) : 'redirect';
                    $pa = get_post($page_a); $pb = get_post($page_b);
                    if ( empty($name) ) { add_settings_error('cab_experiments','e','Name required.'); }
                    elseif ( !$pa || $pa->post_status !== 'publish' ) { add_settings_error('cab_experiments','e','Page A invalid.'); }
                    elseif ( !$pb || $pb->post_status !== 'publish' ) { add_settings_error('cab_experiments','e','Page B invalid.'); }
                    elseif ( $page_a === $page_b ) { add_settings_error('cab_experiments','e','Pages must be different.'); }
                    else {
                        $experiments[] = [ 'id'=>'exp_'.wp_generate_uuid4(), 'name'=>$name, 'page_a_id'=>$page_a, 'page_b_id'=>$page_b, 'traffic_split'=>$split, 'status'=>'running', 'created'=>current_time('mysql'), 'goals'=>$goals, 'test_type'=>$type ];
                        update_option( 'cab_experiments', $experiments );
                    }
                }
            }
            if ( $action === 'toggle' ) {
                $eid = isset($_POST['exp_id']) ? sanitize_text_field(wp_unslash($_POST['exp_id'])) : '';
                if ( CAB_Security::validate_experiment_id($eid) ) {
                    foreach ( $experiments as &$e ) { if ($e['id']===$eid) { $e['status'] = ($e['status']==='running') ? 'paused' : 'running'; } } unset($e);
                    update_option( 'cab_experiments', $experiments );
                }
            }
            if ( $action === 'delete' ) {
                $eid = isset($_POST['exp_id']) ? sanitize_text_field(wp_unslash($_POST['exp_id'])) : '';
                if ( CAB_Security::validate_experiment_id($eid) ) {
                    $experiments = array_values( array_filter( $experiments, function($e) use($eid) { return $e['id']!==$eid; } ) );
                    update_option( 'cab_experiments', $experiments );
                }
            }
        }
        $pages = get_pages(['post_status'=>'publish']);
        settings_errors('cab_experiments');
        ?>
        <div class="wrap cab-wrap"><h1>Experiments</h1>
        <div class="cab-card"><h2>Create New Experiment</h2>
        <?php if(count($experiments)>=CAB_MAX_EXPERIMENTS): ?><p class="notice notice-warning">Max experiments reached.</p><?php else: ?>
        <form method="post"><?php wp_nonce_field('cab_experiment_nonce'); ?><input type="hidden" name="cab_experiment_action" value="create">
        <table class="form-table">
            <tr><th>Experiment Name</th><td><input type="text" name="exp_name" class="regular-text" required maxlength="<?php echo intval(CAB_MAX_INPUT_LENGTH); ?>" placeholder="e.g., Homepage Hero CTA Test"></td></tr>
            <tr><th>Test Type</th><td><select name="exp_type"><option value="redirect">Split URL Redirect</option><option value="element">Element Variation</option></select></td></tr>
            <tr><th>Page A (Control)</th><td><select name="exp_page_a"><?php foreach($pages as $p): ?><option value="<?php echo intval($p->ID); ?>"><?php echo esc_html($p->post_title); ?></option><?php endforeach; ?></select></td></tr>
            <tr><th>Page B (Variant)</th><td><select name="exp_page_b"><?php foreach($pages as $p): ?><option value="<?php echo intval($p->ID); ?>"><?php echo esc_html($p->post_title); ?></option><?php endforeach; ?></select></td></tr>
            <tr><th>Traffic Split (% to B)</th><td><input type="number" name="exp_split" value="50" min="1" max="99"> %</td></tr>
            <tr><th>Goals</th><td>
                <label><input type="checkbox" name="exp_goals[]" value="button_click" checked> Button Clicks</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="form_submit" checked> Form Submissions</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="scroll_depth"> Scroll Depth</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="time_on_page"> Time on Page</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="outbound_click"> Outbound Clicks</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="video_play"> Video Play</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="purchase"> Purchase</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="signup"> Sign Up</label>
                <?php if ( CAB_Security::is_woocommerce_active() ): ?>
                <br><hr style="margin:8px 0;"><strong style="color:#7f54b3;">🛒 WooCommerce Ecommerce Goals:</strong><br>
                <label><input type="checkbox" name="exp_goals[]" value="product_view" checked> Product Page Views</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="add_to_cart" checked> Add to Cart</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="begin_checkout" checked> Begin Checkout</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="ecom_purchase" checked> Completed Purchase (Revenue)</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="cart_abandonment"> Cart Abandonment</label><br>
                <label><input type="checkbox" name="exp_goals[]" value="revenue_per_variant"> Revenue per Variant</label>
                <?php endif; ?>
            </td></tr>
        </table><p class="submit"><input type="submit" class="button-primary" value="Create Experiment"></p></form>
        <?php endif; ?></div>
        <div class="cab-card" style="margin-top:20px;"><h2>All Experiments</h2>
        <?php if(empty($experiments)): ?><p>No experiments yet.</p><?php else: ?>
        <table class="widefat striped"><thead><tr><th>Name</th><th>Type</th><th>Page A</th><th>Page B</th><th>Split</th><th>Status</th><th>Created</th><th>Preview</th><th>Actions</th></tr></thead><tbody>
        <?php foreach($experiments as $exp):
            $st = isset($exp['status'])&&in_array($exp['status'],['running','paused','stopped'],true) ? $exp['status'] : 'unknown';
            $tt = isset($exp['test_type'])&&in_array($exp['test_type'],['redirect','element'],true) ? $exp['test_type'] : 'redirect';
            $preview_a = CAB_Traffic_Splitter::get_preview_url( $exp, 'A' );
            $preview_b = CAB_Traffic_Splitter::get_preview_url( $exp, 'B' );
        ?>
        <tr>
            <td><strong><?php echo esc_html($exp['name']??''); ?></strong><br><small><?php echo esc_html($exp['id']??''); ?></small></td>
            <td><?php echo esc_html($tt); ?></td>
            <td><?php echo esc_html(get_the_title(intval($exp['page_a_id']??0))); ?></td>
            <td><?php echo esc_html(get_the_title(intval($exp['page_b_id']??0))); ?></td>
            <td><?php echo intval($exp['traffic_split']??0); ?>%</td>
            <td><span class="cab-status cab-status-<?php echo esc_attr($st); ?>"><?php echo esc_html(ucfirst($st)); ?></span></td>
            <td><?php echo esc_html($exp['created']??'N/A'); ?></td>
            <td>
                <?php if( $preview_a && $preview_b ): ?>
                <a href="<?php echo esc_url($preview_a); ?>" target="_blank" class="button button-small" title="Preview control version">👁 A</a>
                <a href="<?php echo esc_url($preview_b); ?>" target="_blank" class="button button-small" title="Preview variant version">👁 B</a>
                <?php else: ?>
                <em>—</em>
                <?php endif; ?>
            </td>
            <td>
                <form method="post" style="display:inline;"><?php wp_nonce_field('cab_experiment_nonce'); ?><input type="hidden" name="cab_experiment_action" value="toggle"><input type="hidden" name="exp_id" value="<?php echo esc_attr($exp['id']??''); ?>"><button type="submit" class="button button-small"><?php echo $st==='running'?'Pause':'Resume'; ?></button></form>
                <form method="post" style="display:inline;" onsubmit="return confirm('Delete this experiment?');"><?php wp_nonce_field('cab_experiment_nonce'); ?><input type="hidden" name="cab_experiment_action" value="delete"><input type="hidden" name="exp_id" value="<?php echo esc_attr($exp['id']??''); ?>"><button type="submit" class="button button-small button-link-delete">Delete</button></form>
            </td>
        </tr>
        <?php endforeach; ?></tbody></table><?php endif; ?></div></div>
        <?php
    }
    public function render_settings() {
        if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Insufficient permissions.' ); }
        $pages = get_pages(['post_status'=>'publish']);
        ?>
        <div class="wrap cab-wrap"><h1>A/B Testing Settings</h1>
        <?php if ( CAB_Security::is_gtm4wp_active() ): ?>
        <div class="notice notice-info" style="padding:12px;"><strong>✅ GTM4WP Detected:</strong> Your site already has Google Tag Manager for WordPress installed. Our plugin will <strong>not</strong> inject a duplicate GTM container — it will push experiment data directly to the dataLayer that GTM4WP already manages. You can leave the GTM Container ID field blank below.</div>
        <?php endif; ?>
        <?php if ( CAB_Security::is_woocommerce_active() ): ?>
        <div class="notice notice-info" style="padding:12px;"><strong>🛒 WooCommerce Detected:</strong> Ecommerce A/B tracking is <strong>automatically active</strong>. Add-to-cart, checkout, and purchase events will be tagged with experiment variant data. Orders will show which A/B variant the customer was in.</div>
        <?php endif; ?>
        <form method="post" action="options.php"><?php settings_fields('cab_settings_group'); ?>
        <div class="cab-card"><h2>Analytics Integration</h2><table class="form-table">
            <tr><th>Tracking Method</th><td><select name="cab_tracking_method"><option value="gtm" <?php selected(get_option('cab_tracking_method','gtm'),'gtm'); ?>>Google Tag Manager (Recommended)</option><option value="gtag" <?php selected(get_option('cab_tracking_method','gtm'),'gtag'); ?>>Direct gtag.js</option></select></td></tr>
            <tr><th>GA4 Measurement ID</th><td><input type="text" name="cab_ga4_measurement_id" value="<?php echo esc_attr(get_option('cab_ga4_measurement_id')); ?>" class="regular-text" placeholder="G-XXXXXXXXXX" pattern="^G-[A-Za-z0-9]{6,12}$" maxlength="20"><p class="description">Format: G-XXXXXXXXXX</p></td></tr>
            <tr><th>GTM Container ID</th><td><input type="text" name="cab_gtm_container_id" value="<?php echo esc_attr(get_option('cab_gtm_container_id')); ?>" class="regular-text" placeholder="GTM-XXXXXXX" pattern="^GTM-[A-Za-z0-9]{4,10}$" maxlength="18"><p class="description">Format: GTM-XXXXXXX</p></td></tr>
        </table></div>
        <div class="cab-card" style="margin-top:20px;"><h2>Default Page Assignment</h2><table class="form-table">
            <tr><th>Homepage (Control)</th><td><select name="cab_homepage_id"><option value="">— Select —</option><?php foreach($pages as $p): ?><option value="<?php echo intval($p->ID); ?>" <?php selected(get_option('cab_homepage_id'),$p->ID); ?>><?php echo esc_html($p->post_title); ?></option><?php endforeach; ?></select></td></tr>
            <tr><th>Test Page (Variant)</th><td><select name="cab_testpage_id"><option value="">— Select —</option><?php foreach($pages as $p): ?><option value="<?php echo intval($p->ID); ?>" <?php selected(get_option('cab_testpage_id'),$p->ID); ?>><?php echo esc_html($p->post_title); ?></option><?php endforeach; ?></select></td></tr>
            <tr><th>Traffic Split</th><td><input type="range" name="cab_traffic_split" min="1" max="99" value="<?php echo intval(get_option('cab_traffic_split',50)); ?>" oninput="document.getElementById('split_display').textContent=this.value+'%'"> <span id="split_display"><?php echo intval(get_option('cab_traffic_split',50)); ?>%</span></td></tr>
        </table></div>
        <?php submit_button('Save Settings'); ?></form>
        <?php
        // Handle preview key regeneration (separate form with its own nonce)
        if ( isset( $_POST['cab_regen_preview_key'] ) ) {
            if ( check_admin_referer( 'cab_regen_preview_key_nonce' ) && current_user_can( 'manage_options' ) ) {
                update_option( 'cab_preview_key', wp_generate_password( 24, false, false ) );
                echo '<div class="notice notice-success"><p>Preview key regenerated. Old preview links will stop working.</p></div>';
            }
        }
        // Auto-generate key if it doesn't exist yet (for upgrades from older versions)
        if ( ! get_option( 'cab_preview_key' ) ) {
            update_option( 'cab_preview_key', wp_generate_password( 24, false, false ) );
        }
        $preview_key = get_option( 'cab_preview_key', '' );
        ?>
        <div class="cab-card" style="margin-top:20px;"><h2>🔍 Preview & QA Testing</h2>
            <p>Use <strong>preview links</strong> to test both variants of your experiments without affecting live data. Preview mode:</p>
            <ul style="list-style:disc;padding-left:20px;">
                <li>Bypasses bot detection (works in any browser, tool, or device)</li>
                <li>Bypasses the logged-in admin restriction</li>
                <li>Forces a specific variant (A or B) deterministically</li>
                <li>Does <strong>not</strong> set cookies or fire tracking events (clean QA)</li>
                <li>Works in incognito, different devices, or shared with teammates</li>
            </ul>
            <table class="form-table">
                <tr>
                    <th>Preview Key</th>
                    <td>
                        <code id="cab-preview-key" style="font-size:14px;padding:4px 8px;background:#f0f0f1;user-select:all;"><?php echo esc_html( $preview_key ); ?></code>
                        <button type="button" class="button button-small" onclick="navigator.clipboard.writeText(document.getElementById('cab-preview-key').textContent);this.textContent='Copied!';setTimeout(()=>this.textContent='Copy',1500);">Copy</button>
                        <form method="post" style="display:inline;margin-left:8px;">
                            <?php wp_nonce_field( 'cab_regen_preview_key_nonce' ); ?>
                            <input type="hidden" name="cab_regen_preview_key" value="1">
                            <button type="submit" class="button button-small" onclick="return confirm('Regenerate key? All existing preview links will stop working.');">Regenerate Key</button>
                        </form>
                        <p class="description">This key authenticates preview links. Share it only with people who should see both variants.</p>
                    </td>
                </tr>
                <tr>
                    <th>How to Use</th>
                    <td>
                        <p>Click the <strong>👁 A</strong> and <strong>👁 B</strong> buttons in the Experiments table, or build URLs manually:</p>
                        <code style="display:block;margin:8px 0;padding:8px;background:#f0f0f1;font-size:12px;">https://yoursite.com/your-page/?cab_preview=A&amp;cab_key=<?php echo esc_html( substr( $preview_key, 0, 6 ) ); ?>…</code>
                        <code style="display:block;margin:8px 0;padding:8px;background:#f0f0f1;font-size:12px;">https://yoursite.com/your-page/?cab_preview=B&amp;cab_key=<?php echo esc_html( substr( $preview_key, 0, 6 ) ); ?>…</code>
                    </td>
                </tr>
            </table>
            <div style="margin-top:16px;padding:12px;background:#d4edda;border-left:4px solid #28a745;">
                <strong>🚀 Full Caching Compatibility:</strong><br>
                This plugin is fully compatible with <strong>NitroPack, WP Rocket, LiteSpeed Cache, and Cloudflare</strong>. Both experiment pages stay fully cached and optimized. The A/B split runs client-side via a tiny inline JS that is part of the cached HTML.<br>
                <strong>⚡ After creating or changing an experiment:</strong> Purge your cache once so the new inline splitter JS gets included in the cached page.
            </div>
            <div style="margin-top:12px;padding:12px;background:#fff3cd;border-left:4px solid #ffc107;">
                <strong>⚠️ Why GeoPeeker / Similar Tools Don't Work:</strong><br>
                Tools like GeoPeeker, Google Cache, and web preview services use <strong>server-side rendering</strong> with bot-like user agents. Our plugin intentionally blocks these to protect SEO crawl budget and prevent data pollution. Use the preview links above instead — they work everywhere, including:<br>
                <strong>✅</strong> Incognito windows &nbsp;&nbsp; <strong>✅</strong> Different devices &nbsp;&nbsp; <strong>✅</strong> BrowserStack / LambdaTest &nbsp;&nbsp; <strong>✅</strong> Your phone &nbsp;&nbsp; <strong>✅</strong> Shared with teammates
            </div>
        </div></div>
        <?php
    }

    /**
     * ANALYTICS PAGE — Comprehensive dashboard with all tracked metrics
     */
    public function render_analytics() {
        if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Insufficient permissions.' ); }

        // Handle reset action
        if ( isset( $_POST['cab_reset_analytics'] ) ) {
            if ( check_admin_referer( 'cab_reset_analytics_nonce' ) ) {
                $reset_id = sanitize_text_field( wp_unslash( $_POST['cab_reset_exp_id'] ?? '' ) );
                if ( $reset_id ) {
                    $analytics = get_option( 'cab_analytics', [] );
                    if ( isset( $analytics[$reset_id] ) ) {
                        unset( $analytics[$reset_id] );
                        update_option( 'cab_analytics', $analytics, false );
                    }
                }
            }
        }

        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) $experiments = [];
        $has_woo = CAB_Security::is_woocommerce_active();
        ?>
        <style>
            .cab-analytics-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 16px 0; }
            .cab-stat-card { background: #fff; border: 1px solid #ddd; border-radius: 8px; padding: 16px; text-align: center; }
            .cab-stat-card .cab-stat-label { font-size: 12px; text-transform: uppercase; color: #666; letter-spacing: 0.5px; margin-bottom: 4px; }
            .cab-stat-card .cab-stat-row { display: flex; justify-content: center; gap: 24px; margin-top: 8px; }
            .cab-stat-card .cab-stat-val { font-size: 24px; font-weight: 700; }
            .cab-stat-card .cab-stat-sub { font-size: 11px; color: #888; }
            .cab-stat-card .cab-a { color: #2271b1; }
            .cab-stat-card .cab-b { color: #d63638; }
            .cab-diff-pos { color: #00a32a; font-weight: 600; }
            .cab-diff-neg { color: #d63638; font-weight: 600; }
            .cab-diff-zero { color: #666; }
            .cab-section-title { font-size: 15px; font-weight: 600; margin: 24px 0 8px; padding-bottom: 6px; border-bottom: 2px solid #eee; }
            .cab-funnel-bar { height: 24px; border-radius: 4px; margin: 2px 0; min-width: 2px; transition: width 0.3s; }
            .cab-funnel-row { display: flex; align-items: center; gap: 12px; margin: 6px 0; }
            .cab-funnel-label { min-width: 90px; font-size: 13px; }
            .cab-funnel-bars { flex: 1; display: flex; gap: 2px; }
            .cab-funnel-val { font-size: 12px; color: #666; min-width: 60px; text-align: right; }
        </style>

        <div class="wrap cab-wrap">
            <h1>📊 A/B Testing Analytics</h1>

            <?php if ( empty( $experiments ) ): ?>
                <div class="cab-card"><p>No experiments yet. Create one in the <a href="<?php echo admin_url('admin.php?page=cab-experiments'); ?>">Experiments</a> tab.</p></div>
            <?php else: ?>
                <?php foreach ( $experiments as $exp ):
                    $exp_id = sanitize_text_field( $exp['id'] ?? '' );
                    $stats  = CAB_REST_API::get_experiment_stats( $exp_id );
                    $t      = $stats['totals'];
                    $daily  = $stats['daily'];
                    $st     = $exp['status'] ?? 'unknown';

                    // Helper: calculate rate
                    $rate = function($num_key, $den_key) use ($t) {
                        $a = $t[$den_key . '_control'] > 0 ? round(($t[$num_key . '_control'] / $t[$den_key . '_control']) * 100, 1) : 0;
                        $b = $t[$den_key . '_variant'] > 0 ? round(($t[$num_key . '_variant'] / $t[$den_key . '_variant']) * 100, 1) : 0;
                        return ['a' => $a, 'b' => $b];
                    };

                    // Helper: diff class
                    $diff_class = function($a, $b, $lower_is_better = false) {
                        if ($a == 0 && $b == 0) return 'cab-diff-zero';
                        return ($lower_is_better ? $b < $a : $b > $a) ? 'cab-diff-pos' : ($b == $a ? 'cab-diff-zero' : 'cab-diff-neg');
                    };

                    $ctr = $rate('clicks', 'impressions');
                    $br  = $rate('bounces', 'impressions');
                    $cr  = $rate('conversions', 'impressions');
                    $fr  = $rate('form_submits', 'impressions');
                    $er  = $rate('exit_intents', 'impressions');
                    $engagement_r = $rate('engaged_times', 'impressions');

                    // Statistical significance (conversions)
                    $sig = CAB_Statistics::calculate_significance(
                        $t['impressions_control'], $t['conversions_control'],
                        $t['impressions_variant'], $t['conversions_variant']
                    );

                    // Last 7 days for chart
                    $last7 = [];
                    for ( $i = 6; $i >= 0; $i-- ) {
                        $d = date( 'Y-m-d', strtotime( "-{$i} days", current_time('timestamp') ) );
                        $last7[] = [
                            'date'  => date( 'M j', strtotime($d) ),
                            'imp_a' => intval( $daily[$d]['impressions_control'] ?? 0 ),
                            'imp_b' => intval( $daily[$d]['impressions_variant'] ?? 0 ),
                        ];
                    }
                ?>
                <div class="cab-card" style="margin-bottom:24px;">
                    <h2 style="margin-top:0;">
                        <?php echo esc_html( $exp['name'] ?? 'Unnamed' ); ?>
                        <span class="cab-status cab-status-<?php echo esc_attr($st); ?>" style="font-size:12px;vertical-align:middle;"><?php echo esc_html(ucfirst($st)); ?></span>
                    </h2>
                    <p style="color:#666;margin-top:-8px;">
                        <strong>A:</strong> <?php echo esc_html( get_the_title( intval($exp['page_a_id']??0) ) ); ?> →
                        <strong>B:</strong> <?php echo esc_html( get_the_title( intval($exp['page_b_id']??0) ) ); ?> |
                        Split: <?php echo intval($exp['traffic_split']??50); ?>%
                    </p>

                    <!-- =========================================== -->
                    <!-- OVERVIEW CARDS -->
                    <!-- =========================================== -->
                    <div class="cab-section-title">📈 Overview</div>
                    <div class="cab-analytics-grid">
                        <?php
                        $cards = [
                            ['Impressions', $t['impressions_control'], $t['impressions_variant'], '', false, false],
                            ['Click Rate', $ctr['a'], $ctr['b'], '%', false, true],
                            ['Bounce Rate', $br['a'], $br['b'], '%', true, true],
                            ['Conversion Rate', $cr['a'], $cr['b'], '%', false, true],
                        ];
                        foreach ($cards as $c):
                            $lbl = $c[0]; $va = $c[1]; $vb = $c[2]; $suf = $c[3]; $lower_better = $c[4]; $is_rate = $c[5];
                            $diff = $va > 0 ? round($vb - $va, 1) : 0;
                            $dc = $diff > 0 ? ($lower_better ? 'cab-diff-neg' : 'cab-diff-pos') : ($diff < 0 ? ($lower_better ? 'cab-diff-pos' : 'cab-diff-neg') : 'cab-diff-zero');
                        ?>
                        <div class="cab-stat-card">
                            <div class="cab-stat-label"><?php echo esc_html($lbl); ?></div>
                            <div class="cab-stat-row">
                                <div><div class="cab-stat-val cab-a"><?php echo $is_rate ? $va . $suf : number_format($va); ?></div><div class="cab-stat-sub">Control (A)</div></div>
                                <div><div class="cab-stat-val cab-b"><?php echo $is_rate ? $vb . $suf : number_format($vb); ?></div><div class="cab-stat-sub">Variant (B)</div></div>
                            </div>
                            <?php if ($va > 0 || $vb > 0): ?>
                            <div style="margin-top:6px;font-size:13px;" class="<?php echo $dc; ?>"><?php echo sprintf('%+.1f', $diff); ?><?php echo $suf; ?></div>
                            <?php endif; ?>
                        </div>
                        <?php endforeach; ?>
                    </div>

                    <!-- =========================================== -->
                    <!-- ENGAGEMENT METRICS -->
                    <!-- =========================================== -->
                    <div class="cab-section-title">🎯 Engagement</div>
                    <table class="widefat striped" style="margin-top:8px;">
                        <thead><tr style="background:#f0f0f1;"><th>Metric</th><th style="text-align:center;">Control (A)</th><th style="text-align:center;">Variant (B)</th><th style="text-align:center;">Diff</th></tr></thead>
                        <tbody>
                            <?php
                            $eng_rows = [
                                ['Engaged Visitors (30s+)', 'engaged_times', false],
                                ['Form Submissions', 'form_submits', false],
                                ['Outbound Clicks', 'outbound_clicks', false],
                                ['Exit Intent', 'exit_intents', true],
                            ];
                            foreach ($eng_rows as $row):
                                $label = $row[0]; $key = $row[1]; $lower_better = $row[2];
                                $a_val = intval($t[$key . '_control']);
                                $b_val = intval($t[$key . '_variant']);
                                $a_imp = max(1, $t['impressions_control']);
                                $b_imp = max(1, $t['impressions_variant']);
                                $a_pct = round(($a_val / $a_imp) * 100, 1);
                                $b_pct = round(($b_val / $b_imp) * 100, 1);
                                $diff_pct = $a_pct > 0 ? round($b_pct - $a_pct, 1) : 0;
                                $dc = $diff_pct > 0 ? ($lower_better ? 'cab-diff-neg' : 'cab-diff-pos') : ($diff_pct < 0 ? ($lower_better ? 'cab-diff-pos' : 'cab-diff-neg') : 'cab-diff-zero');
                            ?>
                            <tr>
                                <td><strong><?php echo esc_html($label); ?></strong></td>
                                <td style="text-align:center;"><?php echo number_format($a_val); ?> <small>(<?php echo $a_pct; ?>%)</small></td>
                                <td style="text-align:center;"><?php echo number_format($b_val); ?> <small>(<?php echo $b_pct; ?>%)</small></td>
                                <td style="text-align:center;" class="<?php echo $dc; ?>"><?php echo ($a_pct > 0 || $b_pct > 0) ? sprintf('%+.1f%%', $diff_pct) : '—'; ?></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <!-- =========================================== -->
                    <!-- SCROLL DEPTH FUNNEL -->
                    <!-- =========================================== -->
                    <div class="cab-section-title">📜 Scroll Depth</div>
                    <?php
                    $scroll_levels = [
                        ['25%', 'scroll_25s'],
                        ['50%', 'scroll_50s'],
                        ['75%', 'scroll_75s'],
                        ['100%', 'scroll_100s'],
                    ];
                    $max_scroll = max(1, $t['impressions_control'], $t['impressions_variant']);
                    ?>
                    <div style="margin:8px 0 16px;">
                    <?php foreach ($scroll_levels as $sl):
                        $sa = intval($t[$sl[1] . '_control']);
                        $sb = intval($t[$sl[1] . '_variant']);
                        $wa = round(($sa / $max_scroll) * 100);
                        $wb = round(($sb / $max_scroll) * 100);
                    ?>
                    <div class="cab-funnel-row">
                        <div class="cab-funnel-label"><?php echo $sl[0]; ?></div>
                        <div class="cab-funnel-bars" style="flex-direction:column;">
                            <div class="cab-funnel-bar" style="width:<?php echo max(2,$wa); ?>%;background:#2271b1;" title="A: <?php echo $sa; ?>"></div>
                            <div class="cab-funnel-bar" style="width:<?php echo max(2,$wb); ?>%;background:#d63638;" title="B: <?php echo $sb; ?>"></div>
                        </div>
                        <div class="cab-funnel-val"><span style="color:#2271b1;"><?php echo $sa; ?></span> / <span style="color:#d63638;"><?php echo $sb; ?></span></div>
                    </div>
                    <?php endforeach; ?>
                    <small><span style="color:#2271b1;">■</span> Control (A) &nbsp; <span style="color:#d63638;">■</span> Variant (B)</small>
                    </div>

                    <?php if ($has_woo): ?>
                    <!-- =========================================== -->
                    <!-- WOOCOMMERCE ECOMMERCE -->
                    <!-- =========================================== -->
                    <div class="cab-section-title">🛒 WooCommerce</div>
                    <?php
                    $atc_a = intval($t['add_to_carts_control']); $atc_b = intval($t['add_to_carts_variant']);
                    $pur_a = intval($t['purchases_control']); $pur_b = intval($t['purchases_variant']);
                    $rev_a = floatval($t['revenue_control']); $rev_b = floatval($t['revenue_variant']);
                    $aov_a = $pur_a > 0 ? round($rev_a / $pur_a, 2) : 0;
                    $aov_b = $pur_b > 0 ? round($rev_b / $pur_b, 2) : 0;
                    $imp_a = max(1, $t['impressions_control']); $imp_b = max(1, $t['impressions_variant']);
                    ?>
                    <div class="cab-analytics-grid">
                        <div class="cab-stat-card">
                            <div class="cab-stat-label">Add to Cart</div>
                            <div class="cab-stat-row">
                                <div><div class="cab-stat-val cab-a"><?php echo $atc_a; ?></div><div class="cab-stat-sub"><?php echo round(($atc_a/$imp_a)*100,1); ?>%</div></div>
                                <div><div class="cab-stat-val cab-b"><?php echo $atc_b; ?></div><div class="cab-stat-sub"><?php echo round(($atc_b/$imp_b)*100,1); ?>%</div></div>
                            </div>
                        </div>
                        <div class="cab-stat-card">
                            <div class="cab-stat-label">Purchases</div>
                            <div class="cab-stat-row">
                                <div><div class="cab-stat-val cab-a"><?php echo $pur_a; ?></div><div class="cab-stat-sub"><?php echo round(($pur_a/$imp_a)*100,1); ?>%</div></div>
                                <div><div class="cab-stat-val cab-b"><?php echo $pur_b; ?></div><div class="cab-stat-sub"><?php echo round(($pur_b/$imp_b)*100,1); ?>%</div></div>
                            </div>
                        </div>
                        <div class="cab-stat-card">
                            <div class="cab-stat-label">Revenue</div>
                            <div class="cab-stat-row">
                                <div><div class="cab-stat-val cab-a" style="font-size:20px;">$<?php echo number_format($rev_a,2); ?></div><div class="cab-stat-sub">Control</div></div>
                                <div><div class="cab-stat-val cab-b" style="font-size:20px;">$<?php echo number_format($rev_b,2); ?></div><div class="cab-stat-sub">Variant</div></div>
                            </div>
                            <?php if ($rev_a > 0 || $rev_b > 0): $rev_diff = $rev_a > 0 ? round((($rev_b - $rev_a) / $rev_a) * 100, 1) : 0; ?>
                            <div style="margin-top:6px;font-size:13px;" class="<?php echo $rev_diff > 0 ? 'cab-diff-pos' : ($rev_diff < 0 ? 'cab-diff-neg' : 'cab-diff-zero'); ?>"><?php echo sprintf('%+.1f%%', $rev_diff); ?></div>
                            <?php endif; ?>
                        </div>
                        <div class="cab-stat-card">
                            <div class="cab-stat-label">Avg Order Value</div>
                            <div class="cab-stat-row">
                                <div><div class="cab-stat-val cab-a" style="font-size:20px;">$<?php echo number_format($aov_a,2); ?></div><div class="cab-stat-sub">Control</div></div>
                                <div><div class="cab-stat-val cab-b" style="font-size:20px;">$<?php echo number_format($aov_b,2); ?></div><div class="cab-stat-sub">Variant</div></div>
                            </div>
                        </div>
                    </div>
                    <?php endif; ?>

                    <!-- =========================================== -->
                    <!-- STATISTICAL SIGNIFICANCE -->
                    <!-- =========================================== -->
                    <div style="margin-top:20px;padding:14px;border-radius:4px;background:<?php echo $sig['significant'] ? '#d4edda' : '#fff3cd'; ?>;border-left:4px solid <?php echo $sig['significant'] ? '#28a745' : '#ffc107'; ?>;">
                        <strong><?php echo $sig['significant'] ? '✅ Statistically Significant' : '⏳ Not Yet Significant'; ?></strong><br>
                        <?php echo esc_html( $sig['message'] ); ?><br>
                        <small>Confidence: <?php echo $sig['confidence']; ?>% | p-value: <?php echo $sig['p_value']; ?> | <?php echo ($sig['sample_size_ok'] ?? false) ? '✅ Sample size OK (100+ each)' : '⚠️ Need 100+ impressions per variant'; ?></small>
                    </div>

                    <!-- =========================================== -->
                    <!-- DAILY CHART -->
                    <!-- =========================================== -->
                    <h3 style="margin-top:20px;">Last 7 Days — Daily Impressions</h3>
                    <div style="display:flex;align-items:flex-end;gap:8px;height:120px;padding:10px 0;border-bottom:1px solid #ddd;">
                        <?php
                        $max_imp = 1;
                        foreach ( $last7 as $d ) { $max_imp = max( $max_imp, $d['imp_a'], $d['imp_b'] ); }
                        foreach ( $last7 as $d ):
                            $h_a = max(2, round(($d['imp_a'] / $max_imp) * 100));
                            $h_b = max(2, round(($d['imp_b'] / $max_imp) * 100));
                        ?>
                        <div style="flex:1;text-align:center;">
                            <div style="display:flex;align-items:flex-end;justify-content:center;gap:2px;height:100px;">
                                <div style="width:12px;height:<?php echo $h_a; ?>px;background:#2271b1;border-radius:2px 2px 0 0;" title="A: <?php echo $d['imp_a']; ?>"></div>
                                <div style="width:12px;height:<?php echo $h_b; ?>px;background:#d63638;border-radius:2px 2px 0 0;" title="B: <?php echo $d['imp_b']; ?>"></div>
                            </div>
                            <small style="font-size:10px;color:#666;"><?php echo esc_html($d['date']); ?></small>
                        </div>
                        <?php endforeach; ?>
                    </div>
                    <small><span style="color:#2271b1;">■</span> Control (A) &nbsp; <span style="color:#d63638;">■</span> Variant (B)</small>

                    <!-- Reset -->
                    <form method="post" style="margin-top:16px;">
                        <?php wp_nonce_field('cab_reset_analytics_nonce'); ?>
                        <input type="hidden" name="cab_reset_analytics" value="1">
                        <input type="hidden" name="cab_reset_exp_id" value="<?php echo esc_attr($exp_id); ?>">
                        <button type="submit" class="button button-small button-link-delete" onclick="return confirm('Reset all analytics data for this experiment?');">Reset Analytics</button>
                    </form>
                </div>
                <?php endforeach; ?>

                <!-- GTM DataLayer Events Reference -->
                <div class="cab-card" style="margin-top:20px;">
                    <h2>🏷️ GTM DataLayer Events Reference</h2>
                    <p>These events are automatically pushed to <code>window.dataLayer</code> and tracked in the dashboard above. They are also available in GTM for your custom GA4 tags.</p>
                    <table class="widefat striped">
                        <thead><tr><th>Event Name</th><th>When It Fires</th><th>Dashboard Metric</th></tr></thead>
                        <tbody>
                            <tr><td><code>ab_test_impression</code></td><td>Page load with active experiment</td><td>Impressions</td></tr>
                            <tr><td><code>cab_click</code></td><td>Button/link clicks</td><td>Click Rate</td></tr>
                            <tr><td><code>cab_scroll_depth</code></td><td>25%, 50%, 75%, 100% scroll</td><td>Scroll Depth funnel</td></tr>
                            <tr><td><code>cab_engagement_time</code></td><td>30s active engagement</td><td>Engaged Visitors</td></tr>
                            <tr><td><code>cab_form_submit</code></td><td>Form submissions</td><td>Form Submissions</td></tr>
                            <tr><td><code>cab_outbound_click</code></td><td>Clicks to external sites</td><td>Outbound Clicks</td></tr>
                            <tr><td><code>cab_exit_intent</code></td><td>Mouse leaves viewport / rapid scroll</td><td>Exit Intent</td></tr>
                            <tr><td><code>cab_conversion</code></td><td>Custom conversions via <code>cabTrackConversion()</code></td><td>Conversion Rate</td></tr>
                            <?php if ($has_woo): ?>
                            <tr><td><code>cab_ecom_add_to_cart</code></td><td>WooCommerce add-to-cart</td><td>Add to Cart</td></tr>
                            <tr><td><code>cab_ecom_purchase_complete</code></td><td>Order received page</td><td>Purchases &amp; Revenue</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                    <p style="margin-top:12px;"><strong>Every event includes:</strong> <code>experiment_id</code>, <code>experiment_name</code>, <code>experiment_variant</code></p>
                </div>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * GTM CONTAINER GENERATOR PAGE
     */
    public function render_gtm_generator() {
        if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Insufficient permissions.' ); }
        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) $experiments = [];
        $ga4_id = get_option( 'cab_ga4_measurement_id', '' );
        ?>
        <div class="wrap cab-wrap">
            <h1>🏷️ GTM Container Generator</h1>
            <p>Generate a custom Google Tag Manager container JSON based on your experiment goals. Import it into GTM to get all tags, triggers, and variables set up automatically.</p>

            <?php if ( empty( $experiments ) ): ?>
                <div class="cab-card"><p>No experiments yet. <a href="<?php echo admin_url('admin.php?page=cab-experiments'); ?>">Create one first</a>.</p></div>
            <?php else: ?>

            <?php if ( ! $ga4_id ): ?>
                <div class="notice notice-warning" style="padding:12px;">
                    <strong>⚠️ No GA4 Measurement ID set.</strong> Go to <a href="<?php echo admin_url('admin.php?page=cab-settings'); ?>">Settings</a> and enter your GA4 ID (G-XXXXXXXXXX) first. The container will use a placeholder until then.
                </div>
            <?php endif; ?>

            <form method="post" action="<?php echo admin_url('admin-ajax.php'); ?>">
                <?php wp_nonce_field('cab_generate_gtm_nonce'); ?>
                <input type="hidden" name="action" value="cab_generate_gtm">

                <div class="cab-card">
                    <h2>1. Select Experiment</h2>
                    <select name="gtm_experiment_id" id="cab-gtm-exp-select" style="min-width:300px;">
                        <?php foreach ( $experiments as $exp ):
                            $goals = isset($exp['goals']) && is_array($exp['goals']) ? $exp['goals'] : [];
                        ?>
                        <option value="<?php echo esc_attr($exp['id'] ?? ''); ?>" data-goals="<?php echo esc_attr(implode(',', $goals)); ?>">
                            <?php echo esc_html($exp['name'] ?? 'Unnamed'); ?> (<?php echo esc_html(ucfirst($exp['status'] ?? 'unknown')); ?>)
                        </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="cab-card" style="margin-top:16px;">
                    <h2>2. Select Tags to Include</h2>
                    <p>Check the tags you want in your GTM container. Core tags are always included.</p>

                    <h3 style="margin-top:16px;color:#2271b1;">🔒 Always Included (Core)</h3>
                    <table class="widefat" style="max-width:800px;">
                        <tbody>
                            <tr><td><input type="checkbox" checked disabled> <strong>A/B Test Impression</strong></td><td><code>ab_test_impression</code></td><td>Records which variant a visitor saw</td></tr>
                            <tr><td><input type="checkbox" checked disabled> <strong>Page Load</strong></td><td><code>cab_page_load</code></td><td>Fires on every page with experiment context</td></tr>
                        </tbody>
                    </table>

                    <h3 style="margin-top:20px;color:#2271b1;">📊 Engagement Goals</h3>
                    <table class="widefat" style="max-width:800px;">
                        <tbody>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="button_click" class="cab-gtm-tag" data-goal="button_click"> <strong>Button / Link Clicks</strong></label></td><td><code>cab_click</code></td><td>Any button, link, or CTA click</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="form_submit" class="cab-gtm-tag" data-goal="form_submit"> <strong>Form Submissions</strong></label></td><td><code>cab_form_submit</code></td><td>Contact forms, newsletter signups</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="scroll_depth" class="cab-gtm-tag" data-goal="scroll_depth"> <strong>Scroll Depth</strong></label></td><td><code>cab_scroll_depth</code></td><td>25%, 50%, 75%, 100% scroll milestones</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="time_on_page" class="cab-gtm-tag" data-goal="time_on_page"> <strong>Time on Page</strong></label></td><td><code>cab_time_on_page</code></td><td>Time engagement (every 30s)</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="outbound_click" class="cab-gtm-tag" data-goal="outbound_click"> <strong>Outbound Clicks</strong></label></td><td><code>cab_outbound_click</code></td><td>Clicks to external sites</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="video_play" class="cab-gtm-tag" data-goal="video_play"> <strong>Video Play</strong></label></td><td><code>cab_video_play</code></td><td>YouTube / embedded video plays</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="exit_intent" class="cab-gtm-tag"> <strong>Exit Intent</strong></label></td><td><code>cab_exit_intent</code></td><td>Mouse leaves viewport (desktop)</td></tr>
                        </tbody>
                    </table>

                    <h3 style="margin-top:20px;color:#2271b1;">🎯 Conversion Goals</h3>
                    <table class="widefat" style="max-width:800px;">
                        <tbody>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="conversion" class="cab-gtm-tag" data-goal="purchase,signup"> <strong>Custom Conversions</strong></label></td><td><code>cab_conversion</code></td><td>Purchase, sign up, or custom conversions</td></tr>
                        </tbody>
                    </table>

                    <?php if ( CAB_Security::is_woocommerce_active() ): ?>
                    <h3 style="margin-top:20px;color:#7f54b3;">🛒 WooCommerce Ecommerce</h3>
                    <table class="widefat" style="max-width:800px;">
                        <tbody>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="ecom_product_view" class="cab-gtm-tag" data-goal="product_view"> <strong>Product Page View</strong></label></td><td><code>cab_ecom_product_view</code></td><td>Product detail page loads</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="ecom_add_to_cart" class="cab-gtm-tag" data-goal="add_to_cart"> <strong>Add to Cart</strong></label></td><td><code>cab_ecom_add_to_cart</code></td><td>Add-to-cart button clicks</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="ecom_view_cart" class="cab-gtm-tag"> <strong>View Cart</strong></label></td><td><code>cab_ecom_view_cart</code></td><td>Cart page loads</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="ecom_checkout" class="cab-gtm-tag" data-goal="begin_checkout"> <strong>Begin Checkout</strong></label></td><td><code>cab_ecom_checkout</code></td><td>Checkout page loads</td></tr>
                            <tr><td><label><input type="checkbox" name="gtm_tags[]" value="ecom_purchase" class="cab-gtm-tag" data-goal="ecom_purchase"> <strong>Purchase Complete</strong></label></td><td><code>cab_ecom_purchase_complete</code></td><td>Thank you / order received page</td></tr>
                        </tbody>
                    </table>
                    <?php endif; ?>
                </div>

                <div class="cab-card" style="margin-top:16px;">
                    <h2>3. Generate & Download</h2>
                    <p>Click the button below to generate your custom GTM container JSON. Then import it in GTM → <strong>Admin → Import Container</strong>.</p>
                    <p><button type="submit" class="button button-primary button-hero">⬇️ Generate & Download GTM Container</button></p>
                    <p class="description">The container will include all selected tags, their triggers, and required Data Layer Variables. Your GA4 Measurement ID <code><?php echo esc_html( $ga4_id ?: 'G-XXXXXXXXXX' ); ?></code> will be pre-configured in all tags.</p>
                </div>
            </form>

            <div class="cab-card" style="margin-top:20px;">
                <h2>📋 How to Import into GTM</h2>
                <ol>
                    <li>Open <a href="https://tagmanager.google.com" target="_blank">Google Tag Manager</a></li>
                    <li>Go to <strong>Admin</strong> (gear icon)</li>
                    <li>Click <strong>Import Container</strong></li>
                    <li>Upload the downloaded JSON file</li>
                    <li>Choose <strong>Existing workspace → Default Workspace</strong></li>
                    <li>Select <strong>Merge → Rename conflicting tags</strong> (recommended)</li>
                    <li>Click <strong>Confirm</strong></li>
                    <li>Review the imported tags, then <strong>Submit</strong> to publish</li>
                </ol>
            </div>

            <?php endif; ?>
        </div>
        <script>
        // Auto-check tags that match the selected experiment's goals
        document.getElementById('cab-gtm-exp-select').addEventListener('change', function() {
            var goals = this.options[this.selectedIndex].getAttribute('data-goals').split(',');
            document.querySelectorAll('.cab-gtm-tag').forEach(function(cb) {
                var cbGoals = (cb.getAttribute('data-goal') || '').split(',');
                cb.checked = cbGoals.some(function(g) { return goals.indexOf(g) !== -1; });
            });
        });
        // Trigger on page load
        document.getElementById('cab-gtm-exp-select').dispatchEvent(new Event('change'));
        </script>
        <?php
    }
}

// =============================================================================
// GTM CONTAINER GENERATOR
// =============================================================================
class CAB_GTM_Generator {

    public function __construct() {
        add_action( 'wp_ajax_cab_generate_gtm', [ $this, 'handle_download' ] );
    }

    /**
     * Handle the AJAX download request — generates JSON and sends as file download.
     */
    public function handle_download() {
        if ( ! current_user_can( 'manage_options' ) ) wp_die( 'Unauthorized.' );
        if ( ! check_admin_referer( 'cab_generate_gtm_nonce' ) ) wp_die( 'Security check failed.' );

        $tags_selected = isset( $_POST['gtm_tags'] ) && is_array( $_POST['gtm_tags'] )
            ? array_map( 'sanitize_text_field', $_POST['gtm_tags'] )
            : [];

        $ga4_id = get_option( 'cab_ga4_measurement_id', '' );
        if ( ! $ga4_id ) $ga4_id = 'G-XXXXXXXXXX';

        $container = self::build_container( $tags_selected, $ga4_id );

        $filename = 'gtm-ab-testing-container-' . date('Y-m-d') . '.json';
        header( 'Content-Type: application/json' );
        header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
        header( 'Content-Length: ' . strlen( $container ) );
        echo $container;
        exit;
    }

    /**
     * Build a GTM container JSON from selected tags.
     */
    public static function build_container( $selected_tags, $ga4_id ) {
        $id = 1;
        $tags = [];
        $triggers = [];
        $variables = [];

        // =====================================================================
        // VARIABLES — Always included
        // =====================================================================
        $variables[] = self::make_constant_var( $id++, 'GA4 Measurement ID', $ga4_id );
        $variables[] = self::make_dlv( $id++, 'DLV - experiment_id', 'experiment_id' );
        $variables[] = self::make_dlv( $id++, 'DLV - experiment_name', 'experiment_name' );
        $variables[] = self::make_dlv( $id++, 'DLV - experiment_variant', 'experiment_variant' );
        $variables[] = self::make_dlv( $id++, 'DLV - experiment_goals', 'experiment_goals' );
        $variables[] = self::make_dlv( $id++, 'DLV - page_type', 'page_type' );
        $variables[] = self::make_dlv( $id++, 'DLV - device_type', 'device_type' );

        // =====================================================================
        // CORE TAGS — Always included
        // =====================================================================

        // A/B Test Impression
        $tr_id = $id++;
        $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Test Impression', 'ab_test_impression' );
        $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Test Impression', 'ab_test_impression', $tr_id, [
            'experiment_id' => '{{DLV - experiment_id}}',
            'experiment_name' => '{{DLV - experiment_name}}',
            'experiment_variant' => '{{DLV - experiment_variant}}',
        ]);

        // Page Load
        $tr_id = $id++;
        $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Page Load', 'cab_page_load' );
        $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Page Load', 'cab_page_load', $tr_id, [
            'experiment_id' => '{{DLV - experiment_id}}',
            'experiment_variant' => '{{DLV - experiment_variant}}',
            'page_type' => '{{DLV - page_type}}',
            'device_type' => '{{DLV - device_type}}',
        ]);

        // =====================================================================
        // OPTIONAL TAGS — Based on selection
        // =====================================================================

        if ( in_array( 'button_click', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - click_text', 'click_text' );
            $variables[] = self::make_dlv( $id++, 'DLV - click_url', 'click_url' );
            $variables[] = self::make_dlv( $id++, 'DLV - click_id', 'click_id' );
            $variables[] = self::make_dlv( $id++, 'DLV - click_classes', 'click_classes' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Button Click', 'cab_click' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Button Click', 'cab_click', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'click_text' => '{{DLV - click_text}}',
                'click_url' => '{{DLV - click_url}}',
                'click_id' => '{{DLV - click_id}}',
            ]);
        }

        if ( in_array( 'form_submit', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - form_id', 'form_id' );
            $variables[] = self::make_dlv( $id++, 'DLV - form_action', 'form_action' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Form Submit', 'cab_form_submit' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Form Submit', 'cab_form_submit', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'form_id' => '{{DLV - form_id}}',
            ]);
        }

        if ( in_array( 'scroll_depth', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - scroll_percentage', 'scroll_percentage' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Scroll Depth', 'cab_scroll_depth' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Scroll Depth', 'cab_scroll_depth', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'scroll_percentage' => '{{DLV - scroll_percentage}}',
            ]);
        }

        if ( in_array( 'time_on_page', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - seconds_on_page', 'seconds_on_page' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Time on Page', 'cab_time_on_page' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Time on Page', 'cab_time_on_page', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'seconds_on_page' => '{{DLV - seconds_on_page}}',
            ]);
        }

        if ( in_array( 'outbound_click', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - outbound_url', 'outbound_url' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Outbound Click', 'cab_outbound_click' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Outbound Click', 'cab_outbound_click', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'outbound_url' => '{{DLV - outbound_url}}',
            ]);
        }

        if ( in_array( 'video_play', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - video_title', 'video_title' );
            $variables[] = self::make_dlv( $id++, 'DLV - video_provider', 'video_provider' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Video Play', 'cab_video_play' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Video Play', 'cab_video_play', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'video_title' => '{{DLV - video_title}}',
            ]);
        }

        if ( in_array( 'exit_intent', $selected_tags ) ) {
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Exit Intent', 'cab_exit_intent' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Exit Intent', 'cab_exit_intent', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
            ]);
        }

        if ( in_array( 'conversion', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - conversion_name', 'conversion_name' );
            $variables[] = self::make_dlv( $id++, 'DLV - conversion_value', 'conversion_value' );
            $variables[] = self::make_dlv( $id++, 'DLV - conversion_currency', 'conversion_currency' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - A/B Conversion', 'cab_conversion' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - A/B Conversion', 'cab_conversion', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'conversion_name' => '{{DLV - conversion_name}}',
                'value' => '{{DLV - conversion_value}}',
                'currency' => '{{DLV - conversion_currency}}',
            ]);
        }

        // WooCommerce ecommerce tags
        if ( in_array( 'ecom_product_view', $selected_tags ) ) {
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - Ecom Product View (A/B)', 'cab_ecom_product_view' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - Ecom Product View (A/B)', 'cab_ecom_product_view', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'page_type' => '{{DLV - page_type}}',
            ]);
        }

        if ( in_array( 'ecom_add_to_cart', $selected_tags ) ) {
            $variables[] = self::make_dlv( $id++, 'DLV - product_name', 'product_name' );
            $variables[] = self::make_dlv( $id++, 'DLV - product_price', 'product_price' );
            $variables[] = self::make_dlv( $id++, 'DLV - click_source', 'click_source' );
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - Ecom Add to Cart (A/B)', 'cab_ecom_add_to_cart' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - Ecom Add to Cart (A/B)', 'cab_ecom_add_to_cart', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
                'product_name' => '{{DLV - product_name}}',
                'product_price' => '{{DLV - product_price}}',
                'click_source' => '{{DLV - click_source}}',
            ]);
        }

        if ( in_array( 'ecom_view_cart', $selected_tags ) ) {
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - Ecom View Cart (A/B)', 'cab_ecom_view_cart' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - Ecom View Cart (A/B)', 'cab_ecom_view_cart', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
            ]);
        }

        if ( in_array( 'ecom_checkout', $selected_tags ) ) {
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - Ecom Checkout (A/B)', 'cab_ecom_checkout' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - Ecom Checkout (A/B)', 'cab_ecom_checkout', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
            ]);
        }

        if ( in_array( 'ecom_purchase', $selected_tags ) ) {
            $tr_id = $id++;
            $triggers[] = self::make_custom_event_trigger( $tr_id, 'CE - Ecom Purchase (A/B)', 'cab_ecom_purchase_complete' );
            $tags[] = self::make_ga4_tag( $id++, 'GA4 - Ecom Purchase (A/B)', 'cab_ecom_purchase_complete', $tr_id, [
                'experiment_id' => '{{DLV - experiment_id}}',
                'experiment_variant' => '{{DLV - experiment_variant}}',
            ]);
        }

        // Build container — GTM import requires numeric accountId/containerId
        // at the containerVersion level. Using "0" tells GTM to remap to the
        // importing account's actual IDs.
        $container = [
            'exportFormatVersion' => 2,
            'containerVersion' => [
                'path' => 'accounts/0/containers/0/versions/0',
                'accountId' => '0',
                'containerId' => '0',
                'containerVersionId' => '0',
                'container' => [
                    'path' => 'accounts/0/containers/0',
                    'accountId' => '0',
                    'containerId' => '0',
                    'name' => 'AB Testing Import',
                    'publicId' => 'GTM-IMPORT',
                    'usageContext' => [ 'WEB' ],
                ],
                'tag' => $tags,
                'trigger' => $triggers,
                'variable' => $variables,
            ],
        ];

        return wp_json_encode( $container, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
    }

    // =========================================================================
    // HELPER: Build a GA4 Event Tag
    // =========================================================================
    private static function make_ga4_tag( $id, $name, $event_name, $trigger_id, $params ) {
        $param_list = [];
        foreach ( $params as $k => $v ) {
            $param_list[] = [
                'type' => 'MAP',
                'map' => [
                    [ 'type' => 'TEMPLATE', 'key' => 'name', 'value' => $k ],
                    [ 'type' => 'TEMPLATE', 'key' => 'value', 'value' => $v ],
                ],
            ];
        }
        return [
            'accountId' => '0',
            'containerId' => '0',
            'tagId' => (string) $id,
            'name' => $name,
            'type' => 'gaawe',
            'parameter' => [
                [ 'type' => 'TEMPLATE', 'key' => 'eventName', 'value' => $event_name ],
                [ 'type' => 'TEMPLATE', 'key' => 'measurementIdOverride', 'value' => '{{GA4 Measurement ID}}' ],
                [ 'type' => 'LIST', 'key' => 'eventParameters', 'list' => $param_list ],
                [ 'type' => 'BOOLEAN', 'key' => 'sendEcommerceData', 'value' => 'false' ],
            ],
            'firingTriggerId' => [ (string) $trigger_id ],
        ];
    }

    // =========================================================================
    // HELPER: Build a Custom Event Trigger
    // =========================================================================
    private static function make_custom_event_trigger( $id, $name, $event_name ) {
        return [
            'accountId' => '0',
            'containerId' => '0',
            'triggerId' => (string) $id,
            'name' => $name,
            'type' => 'CUSTOM_EVENT',
            'customEventFilter' => [
                [
                    'type' => 'EQUALS',
                    'parameter' => [
                        [ 'type' => 'TEMPLATE', 'key' => 'arg0', 'value' => '{{_event}}' ],
                        [ 'type' => 'TEMPLATE', 'key' => 'arg1', 'value' => $event_name ],
                    ],
                ],
            ],
        ];
    }

    // =========================================================================
    // HELPER: Build a Data Layer Variable
    // =========================================================================
    private static function make_dlv( $id, $name, $dl_var_name ) {
        return [
            'accountId' => '0',
            'containerId' => '0',
            'variableId' => (string) $id,
            'name' => $name,
            'type' => 'v',
            'parameter' => [
                [ 'type' => 'INTEGER', 'key' => 'dataLayerVersion', 'value' => '2' ],
                [ 'type' => 'BOOLEAN', 'key' => 'setDefaultValue', 'value' => 'false' ],
                [ 'type' => 'TEMPLATE', 'key' => 'name', 'value' => $dl_var_name ],
            ],
        ];
    }

    // =========================================================================
    // HELPER: Build a Constant String Variable
    // =========================================================================
    private static function make_constant_var( $id, $name, $value ) {
        return [
            'accountId' => '0',
            'containerId' => '0',
            'variableId' => (string) $id,
            'name' => $name,
            'type' => 'c',
            'parameter' => [
                [ 'type' => 'TEMPLATE', 'key' => 'value', 'value' => $value ],
            ],
        ];
    }
}

// =============================================================================
// 2. TRAFFIC SPLITTING ENGINE (Cache-Compatible)
// =============================================================================
// Compatible with NitroPack, WP Rocket, LiteSpeed, Cloudflare, etc. because:
//   1. Caching plugins serve HTML from cache BEFORE PHP runs
//   2. PHP template_redirect never fires for cached pages
//   3. Inline JS is part of the cached HTML — it runs every time the page loads
//   4. Both Page A and Page B stay fully cached and optimized
//
// Flow: Visitor → NitroPack serves cached Page A → Inline JS checks cookie →
//       No cookie? Assign variant (A/B) via Math.random → Set cookie →
//       Cookie = B? → window.location.replace(pageBUrl) before page renders
//       Cookie = A? → Stay on Page A (do nothing)
//
// The PHP handle_split() seeds the cookie on cold cache hits but NEVER redirects.
// This ensures NitroPack caches the full HTML (with inline JS) instead of a 302.
// =============================================================================
class CAB_Traffic_Splitter {
    public function __construct() {
        // Client-side splitter: Inline JS in <head> — the ONLY redirect mechanism
        add_action( 'wp_head', [ $this, 'inject_client_side_splitter' ], 0 );
        // Cookie seeder + preview handler: Seeds variant cookie on cold cache, handles preview mode
        add_action( 'template_redirect', [ $this, 'handle_split' ], 1 );
    }

    /**
     * CLIENT-SIDE SPLITTER — Inline in <head>
     *
     * KEY IMPROVEMENTS:
     * 1. Anti-flicker via <style> tag (not JS class) — hides before browser paints
     * 2. <link rel="prefetch"> preloads Page B so redirect is near-instant
     * 3. 2-second safety timeout — page always shows even if something breaks
     * 4. Page B also hidden until URL mask completes — no flash of /home-copy/
     */
    public function inject_client_side_splitter() {
        if ( is_admin() ) return;
        if ( isset( $_GET['cab_preview'], $_GET['cab_key'] ) ) return;

        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) return;

        $pid = get_queried_object_id();
        foreach ( $experiments as $exp ) {
            if ( ! isset( $exp['status'] ) || $exp['status'] !== 'running' ) continue;
            if ( ! isset( $exp['test_type'] ) || $exp['test_type'] !== 'redirect' ) continue;

            $page_a_id = intval( $exp['page_a_id'] ?? 0 );
            $page_b_id = intval( $exp['page_b_id'] ?? 0 );

            // ============================================================
            // PAGE A: Split decision + redirect to B if assigned
            // ============================================================
            if ( intval( $pid ) === $page_a_id ) {
                $cookie_name = 'cab_' . substr( wp_hash( $exp['id'] . 'variant_cookie' ), 0, 16 );
                $page_b_url  = get_permalink( $page_b_id );
                $split       = intval( $exp['traffic_split'] ?? 50 );
                $expiry_days = intval( CAB_COOKIE_EXPIRY_DAYS );
                if ( ! $page_b_url ) continue;

                // Anti-flicker: <style> tag hides html BEFORE any JS runs or browser paints.
                // This is the FIRST thing in <head> — CSS is parsed before scripts.
                //
                // PRELOADING STRATEGY (3 layers, best-to-fallback):
                // 1. Speculation Rules API (Chrome 109+): PRERENDERS Page B in a hidden tab
                //    — redirect is instant, like switching browser tabs (~0ms perceived)
                // 2. <link rel="prerender">: Legacy prerender hint (older Chrome/Edge)
                // 3. <link rel="prefetch">: Downloads Page B HTML in background (all browsers)
                //    — redirect still needs to parse/render, but HTML is already cached (~200ms)
                //
                // NitroPack caches both Page A and Page B as full HTML pages.
                // The inline JS reads the cookie, decides the variant, and redirects if B.
                // No PHP redirect = NitroPack never caches a 302.
                ?>
<style id="cab-af" data-no-optimize="1">html.cab-hide{opacity:0!important;transition:opacity .15s ease-in;}</style>
<script type="speculationrules" data-no-optimize="1">{"prerender":[{"urls":[<?php echo wp_json_encode( esc_url( $page_b_url ) ); ?>],"eagerness":"immediate"}]}</script>
<link rel="prerender" href="<?php echo esc_url( $page_b_url ); ?>" data-no-optimize="1">
<link rel="prefetch" href="<?php echo esc_url( $page_b_url ); ?>" as="document" data-no-optimize="1">
<script data-no-optimize="1" data-cfasync="false">
document.documentElement.className+=' cab-hide';
(function(){
var cn=<?php echo wp_json_encode( $cookie_name ); ?>;
var sp=<?php echo intval( $split ); ?>;
var pb=<?php echo wp_json_encode( esc_url( $page_b_url ) ); ?>;
var ex=<?php echo intval( $expiry_days ); ?>;
function show(){document.documentElement.classList.remove('cab-hide');}
setTimeout(show,2000);
var bp=/bot|crawl|spider|slurp|baiduspider|yandex|duckduck|facebookexternalhit|twitterbot|linkedinbot|googlebot|bingbot|semrush|ahref|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|applebot|ia_archiver|lighthouse|pagespeed|headlesschrome|phantomjs|wget|curl/i;
if(bp.test(navigator.userAgent)){show();return;}
var m=document.cookie.match(new RegExp('(?:^|; )'+cn.replace(/([.$?*|{}()\[\]\\/+^])/g,'\\$1')+'=([^;]*)'));
var v=m?decodeURIComponent(m[1]):null;
if(v!=='A'&&v!=='B'){v=Math.random()*100<sp?'B':'A';var d=new Date();d.setTime(d.getTime()+ex*864e5);document.cookie=cn+'='+v+';expires='+d.toUTCString()+';path=/;SameSite=Lax'+(location.protocol==='https:'?';Secure':'');}
if(v==='B'){window.location.replace(pb);return;}
show();
})();
</script>
                <?php
                return;
            }

            // ============================================================
            // PAGE B: Hide until URL mask completes, then fade in
            // ============================================================
            if ( intval( $pid ) === $page_b_id ) {
                $page_a_url   = get_permalink( $page_a_id );
                $page_a_title = get_the_title( $page_a_id );
                if ( ! $page_a_url ) continue;
                ?>
<style id="cab-af" data-no-optimize="1">html.cab-hide{opacity:0!important;transition:opacity .15s ease-in;}</style>
<script data-no-optimize="1" data-cfasync="false">
document.documentElement.className+=' cab-hide';
(function(){
function show(){document.documentElement.classList.remove('cab-hide');}
setTimeout(show,1500);
try{
var pu=<?php echo wp_json_encode( esc_url( $page_a_url ) ); ?>;
var pt=<?php echo wp_json_encode( esc_html( $page_a_title ) ); ?>;
if(window.history&&window.history.replaceState){
window.history.replaceState(null,'',pu);
if(pt)document.title=pt;
}
}catch(e){}
show();
})();
</script>
                <?php
                return;
            }
        }
    }

    /**
     * PHP HANDLER — template_redirect
     *
     * PREVIEW MODE: Handles ?cab_preview=A|B&cab_key=SECRET for QA testing.
     *
     * COOKIE SEEDING: On cold cache / first visit, sets the variant cookie
     * server-side so it's available when the inline JS runs. Does NOT redirect.
     * The inline JS in <head> is the ONLY redirect mechanism.
     *
     * WHY NO PHP REDIRECT: NitroPack (and other caching plugins) cache the HTTP
     * response. If PHP sends a 302 redirect, NitroPack caches that redirect and
     * serves it to ALL visitors — breaking the split. By only setting a cookie
     * and letting the page render normally, NitroPack caches the full HTML
     * (including our inline splitter JS) and the split works on every cached hit.
     */
    public function handle_split() {
        // =====================================================================
        // PREVIEW MODE: ?cab_preview=A|B&cab_key=SECRET
        // =====================================================================
        if ( isset( $_GET['cab_preview'], $_GET['cab_key'] ) ) {
            $preview_key = get_option( 'cab_preview_key', '' );
            $provided_key = sanitize_text_field( wp_unslash( $_GET['cab_key'] ) );
            $preview_variant = strtoupper( sanitize_text_field( wp_unslash( $_GET['cab_preview'] ) ) );

            if ( $preview_key && hash_equals( $preview_key, $provided_key ) && in_array( $preview_variant, [ 'A', 'B' ], true ) ) {
                $experiments = get_option( 'cab_experiments', [] );
                if ( ! is_array( $experiments ) ) return;
                foreach ( $experiments as $exp ) {
                    if ( ! isset( $exp['status'] ) || $exp['status'] !== 'running' ) continue;
                    if ( ! isset( $exp['test_type'] ) || $exp['test_type'] !== 'redirect' ) continue;
                    if ( ! is_page( intval( $exp['page_a_id'] ) ) && ! is_page( intval( $exp['page_b_id'] ) ) ) continue;

                    if ( $preview_variant === 'B' && is_page( intval( $exp['page_a_id'] ) ) ) {
                        $url = get_permalink( intval( $exp['page_b_id'] ) );
                        if ( $url ) {
                            $url = add_query_arg( [ 'cab_preview' => 'B', 'cab_key' => $provided_key ], $url );
                            wp_safe_redirect( $url, 302 ); exit;
                        }
                    }
                    if ( $preview_variant === 'A' && is_page( intval( $exp['page_b_id'] ) ) ) {
                        $url = get_permalink( intval( $exp['page_a_id'] ) );
                        if ( $url ) {
                            $url = add_query_arg( [ 'cab_preview' => 'A', 'cab_key' => $provided_key ], $url );
                            wp_safe_redirect( $url, 302 ); exit;
                        }
                    }
                }
                return;
            }
        }

        // =====================================================================
        // COOKIE SEEDING: Set variant cookie on cold cache hits
        // NO REDIRECT — inline JS handles that after page is cached
        // =====================================================================
        if ( is_admin() || is_user_logged_in() ) return;

        $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
        if ( self::is_bot( $ua ) ) return;

        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) return;
        foreach ( $experiments as $exp ) {
            if ( ! isset($exp['status'],$exp['test_type']) || $exp['status'] !== 'running' || $exp['test_type'] !== 'redirect' ) continue;
            if ( ! is_page( intval($exp['page_a_id']) ) ) continue;
            $cookie_name = 'cab_' . substr( wp_hash( $exp['id'] . 'variant_cookie' ), 0, 16 );
            // Only seed cookie if not already set
            if ( ! isset( $_COOKIE[$cookie_name] ) ) {
                $variant = ( wp_rand(1,100) <= intval($exp['traffic_split']) ) ? 'B' : 'A';
                $opts = ['expires'=>time()+(CAB_COOKIE_EXPIRY_DAYS*DAY_IN_SECONDS),'path'=>'/','domain'=>'','secure'=>is_ssl(),'httponly'=>false,'samesite'=>'Lax'];
                if (PHP_VERSION_ID>=70300) { setcookie($cookie_name,$variant,$opts); } else { setcookie($cookie_name,$variant,$opts['expires'],$opts['path'],$opts['domain'],$opts['secure'],$opts['httponly']); }
            }
            // NO redirect here — the inline JS in <head> handles the redirect
            // This allows NitroPack to cache the full page HTML with our splitter
        }
    }

    /**
     * SECURITY: Detect bots and crawlers to prevent redirect pollution
     */
    private static function is_bot( $ua ) {
        if ( empty( $ua ) ) return true;
        $bots = 'bot|crawl|spider|slurp|baiduspider|yandex|duckduck|facebookexternalhit|twitterbot|linkedinbot|googlebot|bingbot|semrush|ahref|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|applebot|ia_archiver|mediapartners|adsbot|apis-google|feedfetcher|lighthouse|pagespeed|headlesschrome|phantomjs|wget|curl|python-requests|httpie|go-http-client';
        return (bool) preg_match( '/' . $bots . '/i', $ua );
    }

    /**
     * Generate preview URL for a specific experiment + variant.
     */
    public static function get_preview_url( $exp, $variant = 'A' ) {
        $key = get_option( 'cab_preview_key', '' );
        if ( ! $key ) return '';
        $url = get_permalink( intval( $exp['page_a_id'] ?? 0 ) );
        if ( ! $url ) return '';
        return add_query_arg( [ 'cab_preview' => $variant, 'cab_key' => $key ], $url );
    }
}

// =============================================================================
// 3. FRONTEND TRACKING
// =============================================================================
class CAB_Tracker {
    public function __construct() {
        if ( is_admin() ) return;
        add_action( 'wp_head', [ $this, 'inject_gtm_head' ], 1 );
        add_action( 'wp_body_open', [ $this, 'inject_gtm_body' ], 1 );
        add_action( 'wp_head', [ $this, 'inject_datalayer' ], 2 );
        add_action( 'wp_enqueue_scripts', [ $this, 'enqueue_tracking' ] );
        add_action( 'wp_head', [ $this, 'inject_meta_seo' ] );
    }
    public function inject_gtm_head() {
        $method = get_option('cab_tracking_method','gtm');
        if ( $method === 'gtm' ) {
            // COMPATIBILITY: If GTM4WP is active, it already injects the GTM container — skip ours
            if ( CAB_Security::is_gtm4wp_active() ) return;
            $id = get_option('cab_gtm_container_id');
            if ( $id && preg_match('/^GTM-[A-Za-z0-9]{4,10}$/',$id) ) { ?>
<script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer','<?php echo esc_js($id); ?>');</script>
            <?php }
        }
        if ( $method === 'gtag' ) {
            $id = get_option('cab_ga4_measurement_id');
            if ( $id && preg_match('/^G-[A-Za-z0-9]{6,12}$/',$id) ) { ?>
<script async src="https://www.googletagmanager.com/gtag/js?id=<?php echo esc_attr($id); ?>"></script>
<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config','<?php echo esc_js($id); ?>',{send_page_view:true,cookie_flags:'SameSite=Lax;Secure'});</script>
            <?php }
        }
    }
    public function inject_gtm_body() {
        // COMPATIBILITY: If GTM4WP is active, skip our noscript fallback too
        if ( CAB_Security::is_gtm4wp_active() ) return;
        $id = get_option('cab_gtm_container_id');
        if ( get_option('cab_tracking_method','gtm')==='gtm' && $id && preg_match('/^GTM-[A-Za-z0-9]{4,10}$/',$id) ) { ?>
<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=<?php echo esc_attr($id); ?>" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>
        <?php }
    }
    public function inject_datalayer() {
        $experiments = get_option('cab_experiments',[]); if(!is_array($experiments))$experiments=[];
        $pid = get_queried_object_id(); $active = [];
        foreach ( $experiments as $exp ) {
            if ( !isset($exp['status'])||$exp['status']!=='running' ) continue;
            $cn='cab_'.substr(wp_hash($exp['id'].'variant_cookie'),0,16);
            $page=null; $v=null;
            if ( intval($pid)===intval($exp['page_a_id']) ) { $page='a'; $v='control'; }
            elseif ( intval($pid)===intval($exp['page_b_id']) ) { $page='b'; $v='variant'; }
            if ( !$v && isset($_COOKIE[$cn]) ) { $cv=CAB_Security::validate_variant_cookie(sanitize_text_field($_COOKIE[$cn])); if($cv) $v=($cv==='B'?'variant':'control'); }
            if ($v) { $active[]=['id'=>sanitize_text_field($exp['id']),'name'=>sanitize_text_field($exp['name']),'variant'=>$v,'page'=>$page,'cookieName'=>$cn,'goals'=>isset($exp['goals'])?array_map('sanitize_text_field',$exp['goals']):[]]; }
        }
        $jf = JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT;
        ?>
<script>
window.dataLayer=window.dataLayer||[];
window.dataLayer.push({'event':'cab_page_load','page_id':<?php echo intval($pid); ?>,'page_title':<?php echo wp_json_encode(get_the_title(),$jf); ?>,'page_url':<?php echo wp_json_encode(get_permalink(),$jf); ?>,'page_type':<?php echo wp_json_encode(get_post_type(),$jf); ?>,'is_homepage':<?php echo is_front_page()?'true':'false'; ?>,'timestamp':new Date().toISOString(),'device_type':(window.innerWidth<768)?'mobile':(window.innerWidth<1024)?'tablet':'desktop','viewport_width':window.innerWidth,'viewport_height':window.innerHeight});
<?php if(!empty($active)): foreach($active as $e): ?>
(function(){var ck=document.cookie.match(/(?:^|; )<?php echo preg_quote($e['cookieName'],'/'); ?>=([^;]*)/);var cv=ck?decodeURIComponent(ck[1]):null;var pg=<?php echo wp_json_encode($e['page'],$jf); ?>;if(pg==='a'&&cv==='B')return;if(pg==='b'&&cv==='A')return;
window.dataLayer.push({'event':'ab_test_impression','experiment_id':<?php echo wp_json_encode($e['id'],$jf); ?>,'experiment_name':<?php echo wp_json_encode($e['name'],$jf); ?>,'experiment_variant':<?php echo wp_json_encode($e['variant'],$jf); ?>,'experiment_goals':<?php echo wp_json_encode($e['goals'],$jf); ?>});})();
<?php endforeach; ?>
window.cabActiveExperiments=<?php echo wp_json_encode($active,$jf); ?>;
<?php else: ?>window.cabActiveExperiments=[];<?php endif; ?>
</script>
        <?php
    }
    public function enqueue_tracking() {
        wp_enqueue_script('cab-tracker',CAB_PLUGIN_URL.'assets/js/tracker.js',[],CAB_VERSION,true);
        wp_localize_script('cab-tracker','cabConfig',[
            'restUrl'=>esc_url_raw(rest_url('cab/v1/track')),
            'restNonce'=>wp_create_nonce('wp_rest'),
            'ga4Id'=>esc_js(get_option('cab_ga4_measurement_id','')),
            'trackingMethod'=>esc_js(get_option('cab_tracking_method','gtm')),
            'pageId'=>intval(get_queried_object_id()),
            'isHomepage'=>is_front_page(),
            'version'=>CAB_VERSION,
            // Ecommerce compatibility flags
            'hasGtm4wp'=>CAB_Security::is_gtm4wp_active(),
            'hasWooCommerce'=>CAB_Security::is_woocommerce_active(),
            'isProduct'=>function_exists('is_product') && is_product(),
            'isCart'=>function_exists('is_cart') && is_cart(),
            'isCheckout'=>function_exists('is_checkout') && is_checkout(),
            'isOrderReceived'=>function_exists('is_order_received_page') && is_order_received_page(),
        ]);
    }
    public function inject_meta_seo() {
        $experiments = get_option('cab_experiments',[]); if(!is_array($experiments))return;
        $pid = get_queried_object_id();
        foreach ( $experiments as $exp ) {
            if ( !isset($exp['status'])||$exp['status']!=='running' ) continue;
            if ( intval($pid)===intval($exp['page_b_id']??0) ) {
                $cu = get_permalink(intval($exp['page_a_id']));
                if($cu) { echo '<link rel="canonical" href="'.esc_url($cu).'" />'."\n"; echo '<meta name="robots" content="noindex, follow" />'."\n"; }
            }
        }
    }
}

// =============================================================================
// 4. REST API (Secured)
// =============================================================================
class CAB_REST_API {
    public function __construct() { add_action('rest_api_init',[$this,'register_routes']); }
    public function register_routes() {
        register_rest_route('cab/v1','/experiments',['methods'=>'GET','callback'=>[$this,'get_experiments'],'permission_callback'=>function(){return current_user_can('manage_options');}]);
        register_rest_route('cab/v1','/track',['methods'=>'POST','callback'=>[$this,'track_event'],'permission_callback'=>'__return_true','args'=>[
            'event'=>['required'=>true,'type'=>'string','sanitize_callback'=>'sanitize_text_field','validate_callback'=>function($v){return is_string($v)&&strlen($v)<=100&&preg_match('/^[a-zA-Z0-9_]+$/',$v);}]
        ]]);
        // Analytics: record impressions + conversions from client-side
        register_rest_route('cab/v1','/impression',['methods'=>'POST','callback'=>[$this,'record_impression'],'permission_callback'=>'__return_true']);
    }
    public function get_experiments() {
        CAB_Security::add_security_headers();
        $e=get_option('cab_experiments',[]); if(!is_array($e))$e=[];
        return rest_ensure_response($e);
    }
    public function track_event( $request ) {
        CAB_Security::add_security_headers();
        // SECURITY: Block bot requests from polluting event log
        $ua = $request->get_header('User-Agent') ?? '';
        if ( preg_match('/bot|crawl|spider|slurp|googlebot|bingbot|semrush|ahref|python-requests|curl|wget|headlesschrome|phantomjs/i', $ua) ) {
            return new WP_Error('bot_detected','Bot requests are not tracked.',['status'=>403]);
        }
        // Rate limiting
        if ( CAB_Security::is_rate_limited('track') ) return new WP_Error('rate_limited','Too many requests.',['status'=>429]);
        // Origin validation
        if ( ! CAB_Security::validate_origin() ) return new WP_Error('invalid_origin','Invalid origin.',['status'=>403]);
        // Nonce verification
        $nonce = $request->get_header('X-WP-Nonce');
        if ( !$nonce || !wp_verify_nonce($nonce,'wp_rest') ) return new WP_Error('invalid_nonce','Security check failed.',['status'=>403]);
        // Content-Type enforcement
        $ct = $request->get_content_type();
        if ( !$ct || strpos($ct['value'],'application/json')===false ) return new WP_Error('bad_content_type','Must be JSON.',['status'=>400]);
        $data = $request->get_json_params();
        if ( !is_array($data) ) return new WP_Error('invalid_body','Invalid JSON.',['status'=>400]);
        // Sanitize & log
        $entry = [
            'timestamp'=>current_time('mysql'),
            'event'=>CAB_Security::sanitize_limited_text($data['event']??'',100),
            'experiment'=>CAB_Security::sanitize_limited_text($data['experiment_id']??'',50),
            'variant'=>CAB_Security::sanitize_limited_text($data['variant']??'',20),
            'page_url'=>esc_url_raw(mb_substr($data['page_url']??'',0,500)),
            'ip_hash'=>wp_hash(CAB_Security::get_client_ip()),
        ];
        if ( $entry['event']!=='' && !preg_match('/^cab_[a-z_]{1,80}$/',$entry['event']) ) return new WP_Error('invalid_event','Invalid event.',['status'=>400]);
        $log = get_option('cab_event_log',[]); if(!is_array($log))$log=[];
        $log[] = $entry;
        if(count($log)>CAB_MAX_EVENT_LOG) $log=array_slice($log,-CAB_MAX_EVENT_LOG);
        update_option('cab_event_log',$log,false);
        return rest_ensure_response(['status'=>'ok']);
    }

    /**
     * Record an impression or conversion for analytics dashboard.
     * Called from client-side tracker.js via fetch().
     */
    public function record_impression( $request ) {
        CAB_Security::add_security_headers();
        // Bot check
        $ua = $request->get_header('User-Agent') ?? '';
        if ( preg_match('/bot|crawl|spider|googlebot|bingbot|semrush|headlesschrome|phantomjs/i', $ua) ) {
            return new WP_Error('bot_detected','Bot.',['status'=>403]);
        }
        if ( CAB_Security::is_rate_limited('impression') ) return new WP_Error('rate_limited','Too many.',['status'=>429]);

        $data = $request->get_json_params();
        if ( ! is_array($data) ) return new WP_Error('invalid','Bad data.',['status'=>400]);

        $exp_id  = sanitize_text_field( $data['experiment_id'] ?? '' );
        $variant = sanitize_text_field( $data['variant'] ?? '' );
        $type    = sanitize_text_field( $data['type'] ?? 'impression' ); // impression, conversion, bounce

        if ( ! $exp_id || ! in_array( $variant, ['control','variant'], true ) ) {
            return new WP_Error('invalid','Missing fields.',['status'=>400]);
        }
        if ( ! in_array( $type, ['impression','conversion','bounce','click','scroll_25','scroll_50','scroll_75','scroll_100','form_submit','outbound_click','exit_intent','engaged_time','add_to_cart','purchase'], true ) ) {
            return new WP_Error('invalid','Invalid type.',['status'=>400]);
        }

        self::increment_stat( $exp_id, $variant, $type );

        // Track revenue for purchase events
        if ( $type === 'purchase' && isset( $data['value'] ) ) {
            $revenue = floatval( $data['value'] );
            if ( $revenue > 0 && $revenue < 1000000 ) {
                self::increment_stat_value( $exp_id, $variant, 'revenue', $revenue );
            }
        }

        return rest_ensure_response(['status'=>'ok']);
    }

    /**
     * Increment a daily stat counter for an experiment.
     * Storage: wp_option 'cab_analytics' → { exp_id: { "2026-02-25": { impressions_control: N, ... } } }
     */
    public static function increment_stat( $exp_id, $variant, $type ) {
        $analytics = get_option( 'cab_analytics', [] );
        if ( ! is_array( $analytics ) ) $analytics = [];
        $today = current_time( 'Y-m-d' );
        $key = $type . 's_' . $variant; // e.g. "impressions_control", "conversions_variant", "clicks_control"

        if ( ! isset( $analytics[$exp_id] ) ) $analytics[$exp_id] = [];
        if ( ! isset( $analytics[$exp_id][$today] ) ) $analytics[$exp_id][$today] = [];
        if ( ! isset( $analytics[$exp_id][$today][$key] ) ) $analytics[$exp_id][$today][$key] = 0;

        $analytics[$exp_id][$today][$key]++;

        // Cap storage: keep last 90 days per experiment
        if ( isset( $analytics[$exp_id] ) && count( $analytics[$exp_id] ) > 90 ) {
            ksort( $analytics[$exp_id] );
            $analytics[$exp_id] = array_slice( $analytics[$exp_id], -90, 90, true );
        }

        update_option( 'cab_analytics', $analytics, false );
    }

    /**
     * Add a value to a daily stat (for revenue, time, etc.)
     */
    public static function increment_stat_value( $exp_id, $variant, $type, $value ) {
        $analytics = get_option( 'cab_analytics', [] );
        if ( ! is_array( $analytics ) ) $analytics = [];
        $today = current_time( 'Y-m-d' );
        $key = $type . '_' . $variant;

        if ( ! isset( $analytics[$exp_id] ) ) $analytics[$exp_id] = [];
        if ( ! isset( $analytics[$exp_id][$today] ) ) $analytics[$exp_id][$today] = [];
        if ( ! isset( $analytics[$exp_id][$today][$key] ) ) $analytics[$exp_id][$today][$key] = 0;

        $analytics[$exp_id][$today][$key] += floatval( $value );
        update_option( 'cab_analytics', $analytics, false );
    }

    /**
     * Get aggregated stats for an experiment (all-time totals + daily breakdown).
     */
    public static function get_experiment_stats( $exp_id ) {
        $analytics = get_option( 'cab_analytics', [] );
        $defaults = [
            'impressions_control'=>0,'impressions_variant'=>0,
            'clicks_control'=>0,'clicks_variant'=>0,
            'bounces_control'=>0,'bounces_variant'=>0,
            'conversions_control'=>0,'conversions_variant'=>0,
            'scroll_25s_control'=>0,'scroll_25s_variant'=>0,
            'scroll_50s_control'=>0,'scroll_50s_variant'=>0,
            'scroll_75s_control'=>0,'scroll_75s_variant'=>0,
            'scroll_100s_control'=>0,'scroll_100s_variant'=>0,
            'form_submits_control'=>0,'form_submits_variant'=>0,
            'outbound_clicks_control'=>0,'outbound_clicks_variant'=>0,
            'exit_intents_control'=>0,'exit_intents_variant'=>0,
            'engaged_times_control'=>0,'engaged_times_variant'=>0,
            'add_to_carts_control'=>0,'add_to_carts_variant'=>0,
            'purchases_control'=>0,'purchases_variant'=>0,
            'revenue_control'=>0,'revenue_variant'=>0,
        ];
        if ( ! is_array( $analytics ) || ! isset( $analytics[$exp_id] ) ) {
            return [ 'totals' => $defaults, 'daily' => [] ];
        }
        $days = $analytics[$exp_id];
        $totals = $defaults;
        foreach ( $days as $date => $counters ) {
            foreach ( $counters as $k => $v ) {
                if ( isset( $totals[$k] ) ) $totals[$k] += floatval( $v );
            }
        }
        return [ 'totals' => $totals, 'daily' => $days ];
    }
}

// =============================================================================
// 5. STATISTICS
// =============================================================================
class CAB_Statistics {
    public static function calculate_significance($va,$ca,$vb,$cb) {
        $va=max(0,intval($va));$ca=max(0,min($va,intval($ca)));$vb=max(0,intval($vb));$cb=max(0,min($vb,intval($cb)));
        if($va===0||$vb===0) return ['significant'=>false,'confidence'=>0,'p_value'=>1,'message'=>'Insufficient data'];
        $ra=$ca/$va;$rb=$cb/$vb;$pp=($ca+$cb)/($va+$vb);$se=sqrt($pp*(1-$pp)*(1/$va+1/$vb));
        if($se==0) return ['significant'=>false,'confidence'=>0,'p_value'=>1,'message'=>'No variance'];
        $z=abs($ra-$rb)/$se;$p=2*(1-self::ncdf($z));$c=(1-$p)*100;$s=$p<0.05;$l=$ra>0?(($rb-$ra)/$ra)*100:0;
        return ['significant'=>$s,'confidence'=>round($c,2),'p_value'=>round($p,4),'rate_a'=>round($ra*100,2),'rate_b'=>round($rb*100,2),'lift'=>round($l,2),'z_score'=>round($z,4),'sample_size_ok'=>($va>=100&&$vb>=100),'message'=>$s?sprintf('Significant at %s%% confidence. Variant B %s with %s%% lift.',round($c,1),$l>0?'wins':'loses',round(abs($l),1)):'Not yet significant. Need more data.'];
    }
    private static function ncdf($x){$t=1/(1+0.2316419*abs($x));$d=0.3989422804014327;$p=$d*exp(-$x*$x/2)*$t*(0.3193815+$t*(-0.3565638+$t*(1.781478+$t*(-1.821256+$t*1.330274))));return $x>0?1-$p:$p;}
    public static function min_sample_size($br,$mde,$pow=0.8,$a=0.05){$p=floatval($br);$d=floatval($mde);if($d<=0||$p<=0||$p>=1)return PHP_INT_MAX;return(int)ceil(16*$p*(1-$p)/($d*$d));}
}

// =============================================================================
// 6. WOOCOMMERCE ECOMMERCE INTEGRATION
// =============================================================================
class CAB_WooCommerce {

    public function __construct() {
        if ( ! CAB_Security::is_woocommerce_active() ) return;

        // Server-side: Inject experiment data into WooCommerce order meta
        add_action( 'woocommerce_checkout_order_created', [ $this, 'tag_order_with_experiment' ] );
        add_action( 'woocommerce_new_order',              [ $this, 'tag_order_with_experiment_by_id' ] );

        // DataLayer: Enrich GTM4WP ecommerce pushes with experiment context
        add_action( 'wp_footer', [ $this, 'inject_ecommerce_enrichment_js' ], 999 );

        // WooCommerce hooks for server-side event logging
        add_action( 'woocommerce_add_to_cart',           [ $this, 'log_add_to_cart' ], 10, 6 );
        add_action( 'woocommerce_thankyou',              [ $this, 'log_purchase' ] );

        // Admin: Show experiment data on order detail page
        add_action( 'woocommerce_admin_order_data_after_billing_address', [ $this, 'display_experiment_on_order' ] );
    }

    /**
     * Get the active experiment variant for current visitor from cookies
     */
    private function get_visitor_experiment_data() {
        $experiments = get_option( 'cab_experiments', [] );
        if ( ! is_array( $experiments ) ) return [];
        $result = [];
        foreach ( $experiments as $exp ) {
            if ( ! isset( $exp['status'] ) || $exp['status'] !== 'running' ) continue;
            $cookie_name = 'cab_' . substr( wp_hash( $exp['id'] . 'variant_cookie' ), 0, 16 );
            if ( isset( $_COOKIE[ $cookie_name ] ) ) {
                $cv = CAB_Security::validate_variant_cookie( sanitize_text_field( $_COOKIE[ $cookie_name ] ) );
                if ( $cv ) {
                    $result[] = [
                        'id'      => sanitize_text_field( $exp['id'] ),
                        'name'    => sanitize_text_field( $exp['name'] ),
                        'variant' => $cv === 'B' ? 'variant' : 'control',
                    ];
                }
            }
        }
        return $result;
    }

    /**
     * Tag WooCommerce order with experiment data (stored as order meta)
     * This lets you filter orders in WooCommerce by which A/B variant they came from
     */
    public function tag_order_with_experiment( $order ) {
        $exp_data = $this->get_visitor_experiment_data();
        if ( empty( $exp_data ) ) return;
        foreach ( $exp_data as $exp ) {
            $order->update_meta_data( '_cab_experiment_id', sanitize_text_field( $exp['id'] ) );
            $order->update_meta_data( '_cab_experiment_name', sanitize_text_field( $exp['name'] ) );
            $order->update_meta_data( '_cab_experiment_variant', sanitize_text_field( $exp['variant'] ) );
        }
        $order->save();
    }

    /**
     * Fallback: Tag order by ID (for hooks that only pass order ID)
     */
    public function tag_order_with_experiment_by_id( $order_id ) {
        $order = wc_get_order( $order_id );
        if ( ! $order ) return;
        // Only tag if not already tagged
        if ( $order->get_meta( '_cab_experiment_id' ) ) return;
        $this->tag_order_with_experiment( $order );
    }

    /**
     * Log add-to-cart events with experiment context (server-side backup)
     */
    public function log_add_to_cart( $cart_item_key, $product_id, $quantity, $variation_id, $variation, $cart_item_data ) {
        $exp_data = $this->get_visitor_experiment_data();
        if ( empty( $exp_data ) ) return;
        $product = wc_get_product( $product_id );
        if ( ! $product ) return;
        $log = get_option( 'cab_event_log', [] );
        if ( ! is_array( $log ) ) $log = [];
        $log[] = [
            'timestamp'   => current_time( 'mysql' ),
            'event'       => 'cab_ecom_add_to_cart',
            'experiment'  => $exp_data[0]['id'],
            'variant'     => $exp_data[0]['variant'],
            'product_id'  => intval( $product_id ),
            'product_name'=> sanitize_text_field( $product->get_name() ),
            'quantity'    => intval( $quantity ),
            'price'       => floatval( $product->get_price() ),
            'ip_hash'     => wp_hash( CAB_Security::get_client_ip() ),
        ];
        if ( count( $log ) > CAB_MAX_EVENT_LOG ) $log = array_slice( $log, -CAB_MAX_EVENT_LOG );
        update_option( 'cab_event_log', $log, false );

        // Feed built-in analytics dashboard
        CAB_REST_API::increment_stat( $exp_data[0]['id'], $exp_data[0]['variant'], 'add_to_cart' );
    }

    /**
     * Log purchase events with experiment context and revenue (server-side backup)
     */
    public function log_purchase( $order_id ) {
        $order = wc_get_order( $order_id );
        if ( ! $order ) return;
        $exp_id = $order->get_meta( '_cab_experiment_id' );
        $exp_variant = $order->get_meta( '_cab_experiment_variant' );
        if ( ! $exp_id ) return;
        $log = get_option( 'cab_event_log', [] );
        if ( ! is_array( $log ) ) $log = [];
        $log[] = [
            'timestamp'    => current_time( 'mysql' ),
            'event'        => 'cab_ecom_purchase',
            'experiment'   => sanitize_text_field( $exp_id ),
            'variant'      => sanitize_text_field( $exp_variant ),
            'order_id'     => intval( $order_id ),
            'order_total'  => floatval( $order->get_total() ),
            'currency'     => sanitize_text_field( $order->get_currency() ),
            'items_count'  => intval( $order->get_item_count() ),
            'ip_hash'      => wp_hash( CAB_Security::get_client_ip() ),
        ];
        if ( count( $log ) > CAB_MAX_EVENT_LOG ) $log = array_slice( $log, -CAB_MAX_EVENT_LOG );
        update_option( 'cab_event_log', $log, false );

        // Feed built-in analytics dashboard
        CAB_REST_API::increment_stat( $exp_id, $exp_variant, 'purchase' );
        CAB_REST_API::increment_stat_value( $exp_id, $exp_variant, 'revenue', floatval( $order->get_total() ) );
    }

    /**
     * Display experiment variant data on admin order page
     */
    public function display_experiment_on_order( $order ) {
        $exp_id   = $order->get_meta( '_cab_experiment_id' );
        $exp_name = $order->get_meta( '_cab_experiment_name' );
        $exp_var  = $order->get_meta( '_cab_experiment_variant' );
        if ( ! $exp_id ) return;
        echo '<div class="order_data_column" style="margin-top:12px;padding:8px;background:#f0e6ff;border-left:4px solid #7f54b3;">';
        echo '<h4 style="margin:0 0 4px;">🧪 A/B Test Info</h4>';
        echo '<p style="margin:2px 0;"><strong>Experiment:</strong> ' . esc_html( $exp_name ) . '</p>';
        echo '<p style="margin:2px 0;"><strong>Variant:</strong> ' . esc_html( ucfirst( $exp_var ) ) . '</p>';
        echo '<p style="margin:2px 0;"><small>ID: ' . esc_html( $exp_id ) . '</small></p>';
        echo '</div>';
    }

    /**
     * Inject JavaScript that intercepts GTM4WP ecommerce dataLayer pushes
     * and enriches them with experiment context
     */
    public function inject_ecommerce_enrichment_js() {
        $experiments = $this->get_visitor_experiment_data();
        if ( empty( $experiments ) ) return;
        $jf = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;
        ?>
<script>
(function(){
    'use strict';
    var cabExp = <?php echo wp_json_encode( $experiments[0], $jf ); ?>;
    if (!cabExp) return;

    // =========================================================================
    // INTERCEPT dataLayer.push — enrich any ecommerce event with experiment data
    // This works with GTM4WP, WooCommerce Google Analytics, or any GTM ecommerce setup
    // =========================================================================
    var origPush = Array.prototype.push;
    var ecomEvents = ['add_to_cart','remove_from_cart','view_item','view_item_list',
        'begin_checkout','add_payment_info','add_shipping_info','purchase',
        'gtm4wp.addProductToCartEEC','gtm4wp.productClickEEC','gtm4wp.checkoutStepEEC',
        'gtm4wp.orderCompletedEEC','gtm4wp.changeDetailViewEEC'];

    window.dataLayer = window.dataLayer || [];
    window.dataLayer.push = function() {
        for (var i = 0; i < arguments.length; i++) {
            var obj = arguments[i];
            if (obj && typeof obj === 'object') {
                // Check if this is an ecommerce event
                var isEcom = false;
                if (obj.event && ecomEvents.indexOf(obj.event) !== -1) isEcom = true;
                if (obj.ecommerce) isEcom = true;

                if (isEcom) {
                    // Enrich with experiment data
                    obj.experiment_id = cabExp.id;
                    obj.experiment_name = cabExp.name;
                    obj.experiment_variant = cabExp.variant;

                    // Also nest inside ecommerce object if present (for GA4 ecommerce)
                    if (obj.ecommerce && typeof obj.ecommerce === 'object') {
                        obj.ecommerce.experiment_id = cabExp.id;
                        obj.ecommerce.experiment_name = cabExp.name;
                        obj.ecommerce.experiment_variant = cabExp.variant;
                    }
                }
            }
        }
        return origPush.apply(this, arguments);
    };

    // =========================================================================
    // DIRECT TRACKING: Fire A/B-tagged ecommerce events for WooCommerce pages
    // (works even without GTM4WP — fallback for sites using only our tracker)
    // =========================================================================
    var dl = window.dataLayer;
    var cfg = window.cabConfig || {};

    // Product page view
    if (cfg.isProduct) {
        dl.push({
            'event': 'cab_ecom_product_view',
            'experiment_id': cabExp.id,
            'experiment_name': cabExp.name,
            'experiment_variant': cabExp.variant,
            'page_type': 'product'
        });
    }

    // Cart page
    if (cfg.isCart) {
        dl.push({
            'event': 'cab_ecom_view_cart',
            'experiment_id': cabExp.id,
            'experiment_name': cabExp.name,
            'experiment_variant': cabExp.variant,
            'page_type': 'cart'
        });
    }

    // Checkout page
    if (cfg.isCheckout) {
        dl.push({
            'event': 'cab_ecom_checkout',
            'experiment_id': cabExp.id,
            'experiment_name': cabExp.name,
            'experiment_variant': cabExp.variant,
            'page_type': 'checkout'
        });
    }

    // Order received / Thank you page
    if (cfg.isOrderReceived) {
        dl.push({
            'event': 'cab_ecom_purchase_complete',
            'experiment_id': cabExp.id,
            'experiment_name': cabExp.name,
            'experiment_variant': cabExp.variant,
            'page_type': 'order_received'
        });
    }

    // =========================================================================
    // WOOCOMMERCE AJAX: Intercept add-to-cart AJAX calls
    // =========================================================================
    document.addEventListener('click', function(e) {
        var btn = e.target.closest('.add_to_cart_button, .single_add_to_cart_button, [name="add-to-cart"]');
        if (!btn) return;
        var productName = '';
        var productPrice = '';
        // Try to read product info from the page
        var nameEl = document.querySelector('.product_title, .woocommerce-loop-product__title');
        var priceEl = document.querySelector('.price .woocommerce-Price-amount, .summary .price .amount');
        if (nameEl) productName = nameEl.textContent.trim().substring(0, 100);
        if (priceEl) productPrice = priceEl.textContent.trim().replace(/[^0-9.,]/g, '');

        dl.push({
            'event': 'cab_ecom_add_to_cart',
            'experiment_id': cabExp.id,
            'experiment_name': cabExp.name,
            'experiment_variant': cabExp.variant,
            'product_name': productName,
            'product_price': productPrice,
            'click_source': btn.classList.contains('single_add_to_cart_button') ? 'product_page' : 'listing',
            'timestamp': new Date().toISOString()
        });
    });

})();
</script>
        <?php
    }
}

// =============================================================================
// 7. SECURITY HEADERS
// =============================================================================
class CAB_Security_Headers {
    public function __construct() { add_action('send_headers',[$this,'h']); }
    public function h() { if(!headers_sent()) header('X-Content-Type-Options: nosniff'); }
}

// =============================================================================
// 9. INIT
// =============================================================================
function cab_init() { new CAB_Admin(); new CAB_Traffic_Splitter(); new CAB_Tracker(); new CAB_REST_API(); new CAB_WooCommerce(); new CAB_Security_Headers(); new CAB_GTM_Generator(); }
add_action( 'plugins_loaded', 'cab_init' );

register_activation_hook(__FILE__,function(){
    if(!current_user_can('activate_plugins'))return;
    add_option('cab_experiments',[]);add_option('cab_ga4_measurement_id','');add_option('cab_gtm_container_id','');
    add_option('cab_tracking_method','gtm');add_option('cab_homepage_id','');add_option('cab_testpage_id','');
    add_option('cab_traffic_split',50);add_option('cab_event_log',[]);add_option('cab_analytics',[]);update_option('cab_plugin_version',CAB_VERSION);
    // Generate a secret preview key for QA testing (bypasses bot detection + logged-in checks)
    if ( ! get_option('cab_preview_key') ) {
        update_option( 'cab_preview_key', wp_generate_password( 24, false, false ) );
    }
    flush_rewrite_rules();
});
register_deactivation_hook(__FILE__,function(){if(!current_user_can('activate_plugins'))return;flush_rewrite_rules();});
register_uninstall_hook(__FILE__,'cab_uninstall');
function cab_uninstall(){
    if(!current_user_can('delete_plugins'))return;
    foreach(['cab_experiments','cab_ga4_measurement_id','cab_gtm_container_id','cab_tracking_method','cab_homepage_id','cab_testpage_id','cab_traffic_split','cab_event_log','cab_analytics','cab_plugin_version','cab_preview_key'] as $o) delete_option($o);
    global $wpdb;$wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_cab_rl_%' OR option_name LIKE '_transient_timeout_cab_rl_%'");
}
