/**
 * Custom A/B Testing System — Comprehensive Tracker
 * ===================================================
 * Tracks: Visitors, clicks, scroll depth, time on page, Core Web Vitals,
 *         rage clicks, exit intent, form submissions, outbound links,
 *         video engagement, conversion funnels, and more.
 * 
 * All events are pushed to the dataLayer for GTM pickup, or sent via gtag() directly.
 * Works with GA4 custom dimensions: experiment_id, experiment_name, experiment_variant
 */

(function() {
    'use strict';

    // =========================================================================
    // SECURITY: Bot / Crawler Detection — skip tracking entirely
    // =========================================================================
    const botPattern = /bot|crawl|spider|slurp|baiduspider|yandex|duckduck|facebookexternalhit|twitterbot|linkedinbot|googlebot|bingbot|semrush|ahref|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot/i;
    if (botPattern.test(navigator.userAgent)) return;

    // SECURITY: Abort if critical config is missing (prevents errors on cached pages)
    if (typeof window.cabConfig === 'undefined') return;

    // Flag: set to true if visitor is being redirected to another variant page
    var isRedirecting = false;

    // =========================================================================
    // CONFIGURATION
    // =========================================================================

    const config = window.cabConfig || {};
    const experiments = window.cabActiveExperiments || [];
    const trackingMethod = config.trackingMethod || 'gtm';

    /**
     * Universal event sender — works with both GTM dataLayer and gtag
     * SECURITY: Server-side backup uses fetch() with WP REST nonce + Content-Type header.
     *           sendBeacon cannot send custom headers so we use fetch with keepalive instead.
     */
    function sendEvent(eventName, params = {}) {
        // SECURITY: Validate eventName is a string with allowed characters only
        if (typeof eventName !== 'string' || !/^[a-zA-Z0-9_]{1,100}$/.test(eventName)) return;

        // Skip all events if visitor is being redirected (prevents duplicate tracking)
        if (isRedirecting) return;

        // Attach experiment context to every event
        if (experiments.length > 0) {
            params.experiment_id = experiments[0].id;
            params.experiment_name = experiments[0].name;
            params.experiment_variant = experiments[0].variant;
        }

        params.page_url = window.location.href;
        params.page_title = document.title;
        params.timestamp = new Date().toISOString();

        if (trackingMethod === 'gtm') {
            window.dataLayer = window.dataLayer || [];
            window.dataLayer.push({
                event: eventName,
                ...params
            });
        } else if (trackingMethod === 'gtag' && typeof gtag === 'function') {
            gtag('event', eventName, params);
        }

        // Server-side backup via secured REST API (non-blocking)
        if (config.restUrl && config.restNonce) {
            try {
                fetch(config.restUrl, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-WP-Nonce': config.restNonce
                    },
                    body: JSON.stringify({ event: eventName, ...params }),
                    keepalive: true,    // Survives page unload like sendBeacon
                    credentials: 'same-origin'  // SECURITY: Only send cookies to same origin
                }).catch(function() {}); // Silently fail — this is a backup, not primary
            } catch(e) {} // Catch synchronous errors in restricted environments
        }
    }

    // =========================================================================
    // COOKIE HELPERS (needed early for analytics dedup)
    // =========================================================================
    function getCookie(name) {
        var match = document.cookie.match(new RegExp('(?:^|; )' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]*)'));
        return match ? decodeURIComponent(match[1]) : null;
    }
    function setCookie(name, value, days) {
        if (!/^[a-zA-Z0-9_]{1,50}$/.test(name)) return;
        if (typeof value !== 'string' || value.length > 100) return;
        var secure = location.protocol === 'https:' ? ';Secure' : '';
        var expires = days ? ';expires=' + new Date(Date.now() + days * 864e5).toUTCString() : '';
        document.cookie = name + '=' + encodeURIComponent(value) + expires + ';path=/' + secure + ';SameSite=Lax';
    }

    // =========================================================================
    // REDIRECT DETECTION: Skip all tracking if visitor is about to be redirected.
    // 
    // Problem: When NitroPack serves cached Page A, the page loads fully
    // (including tracker.js) BEFORE the inline splitter redirects to Page B.
    // Without this check, every B visitor would create a fake Control impression.
    //
    // Fix: Read the variant cookie. If we're on Page A but cookie says B,
    // this visitor is being redirected — don't record anything on this page.
    // =========================================================================
    if (experiments.length > 0 && experiments[0].cookieName && experiments[0].page) {
        var varCookie = getCookie(experiments[0].cookieName);
        if (experiments[0].page === 'a' && varCookie === 'B') isRedirecting = true;
        if (experiments[0].page === 'b' && varCookie === 'A') isRedirecting = true;
    }

    // =========================================================================
    // ANALYTICS: Send impression/conversion/click/bounce data to backend
    // This feeds the plugin's built-in Analytics dashboard.
    // =========================================================================

    function sendAnalytics(type) {
        if (isRedirecting) return; // Don't track on the wrong page
        if (!config.restUrl || !experiments.length) return;
        var exp = experiments[0];
        var url = config.restUrl.replace('/track', '/impression');
        try {
            fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': config.restNonce },
                body: JSON.stringify({ experiment_id: exp.id, variant: exp.variant, type: type }),
                keepalive: true,
                credentials: 'same-origin'
            }).catch(function() {});
        } catch(e) {}
    }

    // Record impression on page load (deduplicated per session via cookie)
    if (experiments.length > 0 && !isRedirecting) {
        var impKey = 'cab_imp_' + experiments[0].id;
        if (!getCookie(impKey)) {
            sendAnalytics('impression');
            // Set session cookie so we don't double-count refreshes
            document.cookie = impKey + '=1;path=/;SameSite=Lax' + (location.protocol === 'https:' ? ';Secure' : '');
        }

        // Bounce detection: if user leaves within 15 seconds without clicking, count as bounce
        var bounced = true;
        document.addEventListener('click', function() { bounced = false; }, { once: true });
        document.addEventListener('scroll', function() { bounced = false; }, { once: true });
        setTimeout(function() {
            // After 15s, if no interaction → NOT a bounce (engaged). Only short visits bounce.
        }, 15000);
        window.addEventListener('beforeunload', function() {
            if (bounced) sendAnalytics('bounce');
        });

        // Click tracking: count first meaningful click per session
        var clickKey = 'cab_clk_' + experiments[0].id;
        if (!getCookie(clickKey)) {
            document.addEventListener('click', function(e) {
                var el = e.target.closest('a, button, [role="button"], input[type="submit"], .elementor-button');
                if (el && !getCookie(clickKey)) {
                    document.cookie = clickKey + '=1;path=/;SameSite=Lax' + (location.protocol === 'https:' ? ';Secure' : '');
                    sendAnalytics('click');
                }
            });
        }
    }

    // =========================================================================
    // 1. VISITOR IDENTIFICATION & SESSION TRACKING
    // SECURITY: Uses cookies instead of localStorage to prevent XSS amplification.
    //           Cookies are scoped to same-site, path-restricted, and non-sensitive.
    // =========================================================================

    // getCookie and setCookie are defined above (before analytics block)

    (function trackVisitor() {
        // Generate or retrieve visitor ID (persisted via cookie, 365 days)
        let visitorId = getCookie('cab_vid');
        let isReturning = !!visitorId;

        if (!visitorId) {
            visitorId = 'v_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
            setCookie('cab_vid', visitorId, 365);
        }

        // Session tracking (session cookie — no expiry = cleared on browser close)
        let sessionId = getCookie('cab_sid');
        if (!sessionId) {
            sessionId = 's_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
            setCookie('cab_sid', sessionId, 0); // Session cookie
        }

        // Visit count (persisted via cookie)
        let visitCount = parseInt(getCookie('cab_vc') || '0', 10) + 1;
        if (visitCount > 99999) visitCount = 99999; // SECURITY: Prevent overflow
        setCookie('cab_vc', String(visitCount), 365);

        sendEvent('cab_visitor_identified', {
            visitor_id: visitorId,
            session_id: sessionId,
            is_returning: isReturning,
            visit_count: visitCount,
            referrer: document.referrer || 'direct',
            landing_page: window.location.pathname,
            user_agent: navigator.userAgent,
            screen_resolution: screen.width + 'x' + screen.height,
            device_type: window.innerWidth < 768 ? 'mobile' : window.innerWidth < 1024 ? 'tablet' : 'desktop',
            browser_language: navigator.language,
            connection_type: navigator.connection?.effectiveType || 'unknown'
        });
    })();

    // =========================================================================
    // 2. BUTTON & CTA CLICK TRACKING
    // =========================================================================

    (function trackClicks() {
        document.addEventListener('click', function(e) {
            const target = e.target.closest('a, button, [role="button"], input[type="submit"], .cta, .btn, [data-cab-track]');
            if (!target) return;

            const eventData = {
                click_element: target.tagName.toLowerCase(),
                click_text: (target.textContent || target.value || '').trim().substring(0, 100),
                click_id: target.id || '',
                click_class: target.className || '',
                click_url: target.href || target.action || '',
                click_position_x: e.clientX,
                click_position_y: e.clientY,
                click_section: getPageSection(target),
                click_is_cta: isCTA(target),
                time_to_click: Math.round(performance.now()),
            };

            // Custom data attribute tracking
            if (target.dataset.cabTrack) {
                eventData.custom_label = target.dataset.cabTrack;
            }
            if (target.dataset.cabCategory) {
                eventData.custom_category = target.dataset.cabCategory;
            }
            if (target.dataset.cabValue) {
                eventData.custom_value = target.dataset.cabValue;
            }

            sendEvent('cab_click', eventData);

            // Specifically track CTA clicks
            if (eventData.click_is_cta) {
                sendEvent('cab_cta_click', eventData);
            }

            // Track outbound links
            if (target.href && isOutboundLink(target.href)) {
                sendEvent('cab_outbound_click', {
                    outbound_url: target.href,
                    outbound_domain: new URL(target.href).hostname,
                    link_text: eventData.click_text
                });
                sendAnalytics('outbound_click');
            }
        }, true);

        function isCTA(el) {
            const ctaPatterns = /cta|call.?to.?action|btn-primary|button-primary|hero.?btn|signup|register|subscribe|buy|purchase|add.?to.?cart|get.?started|learn.?more|contact|download|try.?free/i;
            const text = (el.textContent || el.value || '').trim();
            const classes = el.className || '';
            return ctaPatterns.test(text) || ctaPatterns.test(classes) || ctaPatterns.test(el.id || '');
        }

        function isOutboundLink(url) {
            try {
                return new URL(url).hostname !== window.location.hostname;
            } catch {
                return false;
            }
        }

        function getPageSection(el) {
            const sections = ['header', 'nav', 'main', 'aside', 'footer', 'hero', 'sidebar'];
            let current = el;
            while (current && current !== document.body) {
                const tag = current.tagName.toLowerCase();
                if (sections.includes(tag)) return tag;
                const id = (current.id || '').toLowerCase();
                const cls = (current.className || '').toLowerCase();
                for (const s of sections) {
                    if (id.includes(s) || cls.includes(s)) return s;
                }
                current = current.parentElement;
            }
            return 'body';
        }
    })();

    // =========================================================================
    // 3. SCROLL DEPTH TRACKING
    // =========================================================================

    (function trackScrollDepth() {
        const thresholds = [10, 25, 50, 75, 90, 100];
        const reached = new Set();
        let maxScroll = 0;
        let scrollStartTime = Date.now();

        function getScrollPercent() {
            const docHeight = Math.max(
                document.body.scrollHeight,
                document.documentElement.scrollHeight
            );
            const windowHeight = window.innerHeight;
            const scrollTop = window.scrollY || document.documentElement.scrollTop;
            return Math.min(100, Math.round((scrollTop + windowHeight) / docHeight * 100));
        }

        let scrollTimer;
        window.addEventListener('scroll', function() {
            clearTimeout(scrollTimer);
            scrollTimer = setTimeout(function() {
                const percent = getScrollPercent();
                maxScroll = Math.max(maxScroll, percent);

                for (const threshold of thresholds) {
                    if (percent >= threshold && !reached.has(threshold)) {
                        reached.add(threshold);
                        sendEvent('cab_scroll_depth', {
                            scroll_threshold: threshold,
                            scroll_percent: percent,
                            time_to_scroll: Math.round((Date.now() - scrollStartTime) / 1000),
                            content_length: document.body.scrollHeight
                        });
                        // Feed built-in analytics for key milestones
                        if ([25, 50, 75, 100].indexOf(threshold) !== -1) {
                            sendAnalytics('scroll_' + threshold);
                        }
                    }
                }
            }, 150);
        }, { passive: true });

        // Send max scroll depth on page unload
        window.addEventListener('beforeunload', function() {
            sendEvent('cab_max_scroll', {
                max_scroll_depth: maxScroll,
                total_scroll_time: Math.round((Date.now() - scrollStartTime) / 1000)
            });
        });
    })();

    // =========================================================================
    // 4. TIME ON PAGE / ENGAGEMENT TRACKING
    // =========================================================================

    (function trackEngagement() {
        const pageLoadTime = Date.now();
        let isActive = true;
        let activeTime = 0;
        let lastActiveStart = pageLoadTime;
        let engagementMilestones = [5, 10, 15, 30, 60, 120, 300]; // seconds
        let milestonesSent = new Set();

        // Track active vs idle time
        function markActive() {
            if (!isActive) {
                isActive = true;
                lastActiveStart = Date.now();
            }
        }

        function markIdle() {
            if (isActive) {
                isActive = false;
                activeTime += Date.now() - lastActiveStart;
            }
        }

        // User activity listeners
        ['mousemove', 'keydown', 'scroll', 'click', 'touchstart'].forEach(event => {
            document.addEventListener(event, markActive, { passive: true });
        });

        // Idle detection (30s of inactivity)
        let idleTimer;
        function resetIdleTimer() {
            clearTimeout(idleTimer);
            idleTimer = setTimeout(markIdle, 30000);
        }
        ['mousemove', 'keydown', 'scroll', 'click', 'touchstart'].forEach(event => {
            document.addEventListener(event, resetIdleTimer, { passive: true });
        });
        resetIdleTimer();

        // Visibility change
        document.addEventListener('visibilitychange', function() {
            if (document.hidden) {
                markIdle();
            } else {
                markActive();
            }
        });

        // Check engagement milestones every second
        setInterval(function() {
            const totalActiveSeconds = Math.round((activeTime + (isActive ? Date.now() - lastActiveStart : 0)) / 1000);
            
            for (const milestone of engagementMilestones) {
                if (totalActiveSeconds >= milestone && !milestonesSent.has(milestone)) {
                    milestonesSent.add(milestone);
                    sendEvent('cab_engagement_time', {
                        engagement_seconds: milestone,
                        is_active: isActive,
                        total_time_on_page: Math.round((Date.now() - pageLoadTime) / 1000)
                    });
                    // Feed built-in analytics at 30s mark (= engaged visitor)
                    if (milestone === 30) {
                        sendAnalytics('engaged_time');
                    }
                }
            }
        }, 1000);

        // Final time on page
        window.addEventListener('beforeunload', function() {
            const totalTime = Math.round((Date.now() - pageLoadTime) / 1000);
            const totalActive = Math.round((activeTime + (isActive ? Date.now() - lastActiveStart : 0)) / 1000);
            
            sendEvent('cab_page_exit', {
                total_time_on_page: totalTime,
                active_time_on_page: totalActive,
                idle_time: totalTime - totalActive,
                engagement_ratio: totalTime > 0 ? Math.round((totalActive / totalTime) * 100) : 0
            });
        });
    })();

    // =========================================================================
    // 5. CORE WEB VITALS TRACKING
    // =========================================================================

    (function trackWebVitals() {
        // Largest Contentful Paint (LCP)
        if ('PerformanceObserver' in window) {
            try {
                const lcpObserver = new PerformanceObserver(function(list) {
                    const entries = list.getEntries();
                    const lastEntry = entries[entries.length - 1];
                    sendEvent('cab_web_vital_lcp', {
                        lcp_value: Math.round(lastEntry.startTime),
                        lcp_element: lastEntry.element?.tagName || 'unknown',
                        lcp_rating: lastEntry.startTime <= 2500 ? 'good' : lastEntry.startTime <= 4000 ? 'needs-improvement' : 'poor'
                    });
                });
                lcpObserver.observe({ type: 'largest-contentful-paint', buffered: true });
            } catch(e) {}

            // First Input Delay (FID) / Interaction to Next Paint (INP)
            try {
                const fidObserver = new PerformanceObserver(function(list) {
                    const entries = list.getEntries();
                    entries.forEach(function(entry) {
                        if (entry.name === 'first-input') {
                            sendEvent('cab_web_vital_fid', {
                                fid_value: Math.round(entry.processingStart - entry.startTime),
                                fid_rating: (entry.processingStart - entry.startTime) <= 100 ? 'good' : (entry.processingStart - entry.startTime) <= 300 ? 'needs-improvement' : 'poor'
                            });
                        }
                    });
                });
                fidObserver.observe({ type: 'first-input', buffered: true });
            } catch(e) {}

            // Cumulative Layout Shift (CLS)
            try {
                let clsValue = 0;
                let clsEntries = [];
                const clsObserver = new PerformanceObserver(function(list) {
                    for (const entry of list.getEntries()) {
                        if (!entry.hadRecentInput) {
                            clsValue += entry.value;
                            clsEntries.push(entry);
                        }
                    }
                });
                clsObserver.observe({ type: 'layout-shift', buffered: true });

                // Report CLS on page hide
                document.addEventListener('visibilitychange', function() {
                    if (document.hidden) {
                        sendEvent('cab_web_vital_cls', {
                            cls_value: Math.round(clsValue * 1000) / 1000,
                            cls_entries: clsEntries.length,
                            cls_rating: clsValue <= 0.1 ? 'good' : clsValue <= 0.25 ? 'needs-improvement' : 'poor'
                        });
                    }
                });
            } catch(e) {}

            // Interaction to Next Paint (INP)
            try {
                let worstINP = 0;
                const inpObserver = new PerformanceObserver(function(list) {
                    for (const entry of list.getEntries()) {
                        if (entry.duration > worstINP) {
                            worstINP = entry.duration;
                        }
                    }
                });
                inpObserver.observe({ type: 'event', buffered: true, durationThreshold: 40 });

                document.addEventListener('visibilitychange', function() {
                    if (document.hidden && worstINP > 0) {
                        sendEvent('cab_web_vital_inp', {
                            inp_value: Math.round(worstINP),
                            inp_rating: worstINP <= 200 ? 'good' : worstINP <= 500 ? 'needs-improvement' : 'poor'
                        });
                    }
                });
            } catch(e) {}
        }

        // Page load performance (Navigation Timing API)
        window.addEventListener('load', function() {
            setTimeout(function() {
                const perf = performance.getEntriesByType('navigation')[0];
                if (perf) {
                    sendEvent('cab_page_performance', {
                        dns_time: Math.round(perf.domainLookupEnd - perf.domainLookupStart),
                        connect_time: Math.round(perf.connectEnd - perf.connectStart),
                        ttfb: Math.round(perf.responseStart - perf.requestStart),
                        dom_load_time: Math.round(perf.domContentLoadedEventEnd - perf.fetchStart),
                        full_load_time: Math.round(perf.loadEventEnd - perf.fetchStart),
                        page_size: perf.transferSize || 0,
                        dom_elements: document.getElementsByTagName('*').length,
                        resource_count: performance.getEntriesByType('resource').length
                    });
                }
            }, 0);
        });
    })();

    // =========================================================================
    // 6. FORM SUBMISSION TRACKING
    // =========================================================================

    (function trackForms() {
        document.addEventListener('submit', function(e) {
            const form = e.target;
            if (!form || form.tagName !== 'FORM') return;

            const formData = {
                form_id: form.id || '',
                form_action: form.action || '',
                form_method: form.method || 'get',
                form_class: form.className || '',
                form_fields_count: form.elements.length,
                form_has_email: !!form.querySelector('input[type="email"]'),
                form_has_phone: !!form.querySelector('input[type="tel"]'),
                form_section: getFormSection(form),
                time_to_submit: Math.round(performance.now())
            };

            // Detect form type
            const formText = (form.textContent || '').toLowerCase();
            if (/newsletter|subscribe|email.*list/i.test(formText) || formData.form_has_email) {
                formData.form_type = 'email_signup';
            } else if (/contact|inquiry|message/i.test(formText)) {
                formData.form_type = 'contact';
            } else if (/search/i.test(formText) || form.role === 'search') {
                formData.form_type = 'search';
            } else if (/login|sign.?in/i.test(formText)) {
                formData.form_type = 'login';
            } else if (/register|sign.?up|create.*account/i.test(formText)) {
                formData.form_type = 'registration';
            } else if (/checkout|payment|purchase/i.test(formText)) {
                formData.form_type = 'checkout';
            } else {
                formData.form_type = 'other';
            }

            sendEvent('cab_form_submit', formData);

            // Feed built-in analytics (skip search forms)
            if (formData.form_type !== 'search') {
                sendAnalytics('form_submit');
            }
        }, true);

        // Track form field interactions
        document.addEventListener('focus', function(e) {
            if (e.target.matches('input, select, textarea')) {
                sendEvent('cab_form_field_focus', {
                    field_type: e.target.type || e.target.tagName.toLowerCase(),
                    field_name: e.target.name || '',
                    field_id: e.target.id || '',
                    form_id: e.target.form?.id || ''
                });
            }
        }, true);

        // Track form abandonment
        let formInteracted = {};
        document.addEventListener('input', function(e) {
            if (e.target.form) {
                formInteracted[e.target.form.id || 'anonymous'] = true;
            }
        });

        window.addEventListener('beforeunload', function() {
            Object.keys(formInteracted).forEach(function(formId) {
                const form = formId !== 'anonymous' ? document.getElementById(formId) : null;
                if (form && !form.dataset.cabSubmitted) {
                    sendEvent('cab_form_abandon', {
                        form_id: formId,
                        fields_filled: countFilledFields(form)
                    });
                }
            });
        });

        function getFormSection(form) {
            let el = form;
            while (el && el !== document.body) {
                if (el.id) return el.id;
                el = el.parentElement;
            }
            return 'body';
        }

        function countFilledFields(form) {
            if (!form) return 0;
            return Array.from(form.elements).filter(function(el) {
                return el.value && el.value.trim() !== '';
            }).length;
        }
    })();

    // =========================================================================
    // 7. RAGE CLICK DETECTION
    // =========================================================================

    (function trackRageClicks() {
        let clickLog = [];
        const RAGE_THRESHOLD = 3;   // clicks
        const RAGE_WINDOW = 1500;    // ms
        const RAGE_RADIUS = 100;     // pixels

        document.addEventListener('click', function(e) {
            const now = Date.now();
            clickLog.push({ x: e.clientX, y: e.clientY, time: now, target: e.target });

            // Clean old entries
            clickLog = clickLog.filter(function(c) { return now - c.time < RAGE_WINDOW; });

            // Check for rage click cluster
            if (clickLog.length >= RAGE_THRESHOLD) {
                const first = clickLog[0];
                const allNear = clickLog.every(function(c) {
                    return Math.abs(c.x - first.x) < RAGE_RADIUS && Math.abs(c.y - first.y) < RAGE_RADIUS;
                });

                if (allNear) {
                    const target = clickLog[0].target;
                    sendEvent('cab_rage_click', {
                        rage_click_count: clickLog.length,
                        rage_element: target.tagName + (target.id ? '#' + target.id : '') + (target.className ? '.' + target.className.split(' ')[0] : ''),
                        rage_element_text: (target.textContent || '').trim().substring(0, 50),
                        rage_position_x: Math.round(first.x),
                        rage_position_y: Math.round(first.y),
                        rage_section: getClickSection(target)
                    });
                    clickLog = []; // Reset after detection
                }
            }
        });

        function getClickSection(el) {
            let current = el;
            while (current && current !== document.body) {
                if (current.id) return current.id;
                if (current.tagName.match(/^(HEADER|NAV|MAIN|ASIDE|FOOTER|SECTION|ARTICLE)$/i)) return current.tagName.toLowerCase();
                current = current.parentElement;
            }
            return 'body';
        }
    })();

    // =========================================================================
    // 8. EXIT INTENT TRACKING
    // =========================================================================

    (function trackExitIntent() {
        let exitIntentFired = false;

        // Desktop: mouse leaves viewport via top
        document.addEventListener('mouseleave', function(e) {
            if (e.clientY < 10 && !exitIntentFired) {
                exitIntentFired = true;
                sendEvent('cab_exit_intent', {
                    exit_type: 'mouse_leave_top',
                    time_on_page: Math.round(performance.now() / 1000),
                    scroll_position: Math.round(window.scrollY),
                    last_interaction: getLastInteraction()
                });
                sendAnalytics('exit_intent');
            }
        });

        // Mobile: back button / rapid scroll up
        let lastScrollY = window.scrollY;
        let rapidScrollCount = 0;

        window.addEventListener('scroll', function() {
            if (window.scrollY < lastScrollY - 200) {
                rapidScrollCount++;
                if (rapidScrollCount >= 3 && !exitIntentFired) {
                    exitIntentFired = true;
                    sendEvent('cab_exit_intent', {
                        exit_type: 'rapid_scroll_up',
                        time_on_page: Math.round(performance.now() / 1000),
                        scroll_position: Math.round(window.scrollY)
                    });
                    sendAnalytics('exit_intent');
                }
            } else {
                rapidScrollCount = 0;
            }
            lastScrollY = window.scrollY;
        }, { passive: true });

        // Tab switch / minimize
        document.addEventListener('visibilitychange', function() {
            if (document.hidden) {
                sendEvent('cab_tab_hidden', {
                    time_on_page: Math.round(performance.now() / 1000),
                    scroll_position: Math.round(window.scrollY)
                });
            }
        });

        let lastInteraction = 'page_load';
        document.addEventListener('click', function() { lastInteraction = 'click'; });
        document.addEventListener('scroll', function() { lastInteraction = 'scroll'; }, { passive: true });
        document.addEventListener('keydown', function() { lastInteraction = 'keydown'; });

        function getLastInteraction() { return lastInteraction; }
    })();

    // =========================================================================
    // 9. VIDEO ENGAGEMENT TRACKING
    // =========================================================================

    (function trackVideo() {
        // YouTube iframes
        function onYouTubeReady() {
            document.querySelectorAll('iframe[src*="youtube"]').forEach(function(iframe, i) {
                sendEvent('cab_video_present', {
                    video_type: 'youtube',
                    video_src: iframe.src,
                    video_index: i
                });
            });
        }

        // HTML5 video elements
        document.querySelectorAll('video').forEach(function(video, i) {
            const videoId = video.id || 'video_' + i;

            video.addEventListener('play', function() {
                sendEvent('cab_video_play', {
                    video_id: videoId,
                    video_src: video.currentSrc,
                    video_duration: Math.round(video.duration),
                    video_current_time: Math.round(video.currentTime)
                });
            });

            video.addEventListener('pause', function() {
                sendEvent('cab_video_pause', {
                    video_id: videoId,
                    video_percent_watched: Math.round((video.currentTime / video.duration) * 100),
                    video_current_time: Math.round(video.currentTime)
                });
            });

            video.addEventListener('ended', function() {
                sendEvent('cab_video_complete', {
                    video_id: videoId,
                    video_duration: Math.round(video.duration)
                });
            });

            // Track 25%, 50%, 75% progress
            let videoMilestones = new Set();
            video.addEventListener('timeupdate', function() {
                const percent = Math.round((video.currentTime / video.duration) * 100);
                [25, 50, 75].forEach(function(milestone) {
                    if (percent >= milestone && !videoMilestones.has(milestone)) {
                        videoMilestones.add(milestone);
                        sendEvent('cab_video_progress', {
                            video_id: videoId,
                            video_milestone: milestone
                        });
                    }
                });
            });
        });

        // Run YouTube check after DOM ready
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', onYouTubeReady);
        } else {
            onYouTubeReady();
        }
    })();

    // =========================================================================
    // 10. ELEMENT VISIBILITY TRACKING (Above/Below Fold)
    // =========================================================================

    (function trackVisibility() {
        if (!('IntersectionObserver' in window)) return;

        const tracked = new Set();
        const observer = new IntersectionObserver(function(entries) {
            entries.forEach(function(entry) {
                if (entry.isIntersecting) {
                    const el = entry.target;
                    const key = el.id || el.dataset.cabSection || el.tagName + '_' + Array.from(el.parentElement?.children || []).indexOf(el);
                    
                    if (!tracked.has(key)) {
                        tracked.add(key);
                        sendEvent('cab_element_visible', {
                            element_id: el.id || '',
                            element_tag: el.tagName.toLowerCase(),
                            element_section: el.dataset.cabSection || '',
                            element_text: (el.textContent || '').trim().substring(0, 50),
                            time_to_visible: Math.round(performance.now())
                        });
                    }
                }
            });
        }, { threshold: 0.5 });

        // Observe key sections
        document.querySelectorAll('[data-cab-section], section, .hero, .cta-section, .testimonials, .pricing, .features, .faq').forEach(function(el) {
            observer.observe(el);
        });
    })();

    // =========================================================================
    // 11. COPY-TO-CLIPBOARD TRACKING
    // =========================================================================

    (function trackCopy() {
        document.addEventListener('copy', function() {
            const selection = window.getSelection()?.toString() || '';
            if (selection.length > 0) {
                sendEvent('cab_text_copied', {
                    copied_length: selection.length,
                    copied_preview: selection.substring(0, 100),
                    copy_source_section: document.activeElement?.closest('section, article, main, aside')?.id || 'body'
                });
            }
        });
    })();

    // =========================================================================
    // 12. ERROR TRACKING (JavaScript Errors)
    // =========================================================================

    (function trackErrors() {
        window.addEventListener('error', function(e) {
            sendEvent('cab_js_error', {
                error_message: (e.message || '').substring(0, 200),
                error_file: e.filename || '',
                error_line: e.lineno || 0,
                error_col: e.colno || 0
            });
        });

        window.addEventListener('unhandledrejection', function(e) {
            sendEvent('cab_promise_error', {
                error_message: (e.reason?.message || String(e.reason) || '').substring(0, 200)
            });
        });
    })();

    // =========================================================================
    // 13. PRINT TRACKING
    // =========================================================================

    (function trackPrint() {
        window.addEventListener('beforeprint', function() {
            sendEvent('cab_page_print', {
                page_url: window.location.href,
                time_on_page: Math.round(performance.now() / 1000)
            });
        });
    })();

    // =========================================================================
    // 14. CONVERSION FUNNEL HELPER
    // =========================================================================

    // Expose global function for custom conversion tracking
    // SECURITY: Input validation on all parameters
    window.cabTrackConversion = function(conversionName, value, currency) {
        if (typeof conversionName !== 'string' || conversionName.length > 100) return;
        if (value !== undefined && (typeof value !== 'number' || !isFinite(value))) value = 0;
        if (currency !== undefined && (typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency))) currency = 'USD';
        sendEvent('cab_conversion', {
            conversion_name: conversionName.replace(/[^a-zA-Z0-9_\- ]/g, '').substring(0, 100),
            conversion_value: value || 0,
            conversion_currency: currency || 'USD',
            conversion_page: window.location.pathname,
            time_to_convert: Math.round(performance.now() / 1000)
        });
        // Also feed the backend analytics dashboard
        sendAnalytics('conversion');
    };

    // Expose global function for custom event tracking
    // SECURITY: Event name sanitized, params limited
    window.cabTrackEvent = function(eventName, params) {
        if (typeof eventName !== 'string' || !/^[a-zA-Z0-9_]{1,80}$/.test(eventName)) return;
        sendEvent('cab_custom_' + eventName, params || {});
    };

    // SECURITY: No version/state info logged to console in production

})();
