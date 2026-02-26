/**
 * Custom A/B Testing System — Admin JS
 */
(function($) {
    'use strict';

    $(document).ready(function() {
        // Confirm delete actions
        $('.button-link-delete').on('click', function(e) {
            if (!confirm('Are you sure you want to delete this experiment? This cannot be undone.')) {
                e.preventDefault();
            }
        });

        // Traffic split slider display
        $('input[name="cab_traffic_split"], input[name="exp_split"]').on('input change', function() {
            var val = $(this).val();
            var display = $(this).siblings('#split_display, .split-display');
            if (display.length) {
                display.text(val + '%');
            }
        });
    });
})(jQuery);
