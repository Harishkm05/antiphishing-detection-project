(function() {
    // Prevent script from running multiple times on the same page (e.g. inside nested frames if not desired)
    if (window.self !== window.top) return; 

    const currentUrl = window.location.href;

    // Check if the URL is valid HTTP/HTTPS
    if (!currentUrl.startsWith('http://') && !currentUrl.startsWith('https://')) {
        return;
    }

    // Step 1: Check if this site is already bypassed in the current session
    chrome.runtime.sendMessage({ action: 'checkBypassed', url: currentUrl }, (response) => {
        if (chrome.runtime.lastError) {
            console.error('Phishing Detector: failed to communicate with background service worker.');
            return;
        }

        if (response && response.bypassed) {
            // Already bypassed, do not show warning
            return;
        }

        // Step 2: Check safety status of the current URL
        chrome.runtime.sendMessage({ action: 'checkUrl', url: currentUrl }, (safetyResponse) => {
            if (chrome.runtime.lastError) {
                console.error('Phishing Detector: failed to fetch safety rating.');
                return;
            }

            if (safetyResponse && safetyResponse.success) {
                const score = safetyResponse.score;
                
                // Boundaries: 
                // 90-100 = Safe (no action)
                // 50-89 = Suspicious (warning overlay with Go Back / Continue)
                // 0-49 = Dangerous (strong warning overlay with Go Back to Safety / Continue Anyway)
                if (score < 50) {
                    showWarningOverlay(currentUrl, score, 'Dangerous');
                } else if (score < 90) {
                    showWarningOverlay(currentUrl, score, 'Suspicious');
                }
            }
        });
    });

    // Injects a highly styled warning page using Shadow DOM
    function showWarningOverlay(url, score, classification) {
        // Prevent duplicate overlays
        if (document.getElementById('phishing-detector-warning-overlay')) return;

        // Create outer container
        const overlayContainer = document.createElement('div');
        overlayContainer.id = 'phishing-detector-warning-overlay';
        
        // Inline styles for absolute viewport cover
        Object.assign(overlayContainer.style, {
            position: 'fixed',
            top: '0',
            left: '0',
            width: '100vw',
            height: '100vh',
            zIndex: '2147483647', // Max z-index to stay on top
            backgroundColor: '#0f172a', // Opaque background
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            boxSizing: 'border-box',
            pointerEvents: 'auto'
        });

        // Attach Shadow DOM for complete style isolation
        const shadowRoot = overlayContainer.attachShadow({ mode: 'open' });

        // Define CSS styling for shadow elements
        const style = document.createElement('style');
        style.textContent = `
            :host {
                all: initial;
            }
            .overlay-wrapper {
                width: 100vw;
                height: 100vh;
                display: flex;
                align-items: center;
                justify-content: center;
                background: radial-gradient(circle at top right, #1e293b, #0f172a);
                color: #f8fafc;
                font-family: system-ui, -apple-system, sans-serif;
                box-sizing: border-box;
                padding: 20px;
            }
            .card {
                background-color: rgba(30, 41, 59, 0.85);
                border: 1px solid rgba(255, 255, 255, 0.08);
                backdrop-filter: blur(16px);
                -webkit-backdrop-filter: blur(16px);
                border-radius: 16px;
                width: 100%;
                max-width: 500px;
                padding: 32px;
                box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
                text-align: center;
                box-sizing: border-box;
            }
            .icon {
                font-size: 4rem;
                margin-bottom: 16px;
                display: block;
            }
            .title {
                font-size: 1.6rem;
                font-weight: 800;
                margin: 0 0 8px 0;
                letter-spacing: -0.025em;
                text-transform: uppercase;
            }
            .title-dangerous {
                color: #f87171;
            }
            .title-suspicious {
                color: #fbbf24;
            }
            .subtitle {
                font-size: 0.95rem;
                color: #94a3b8;
                margin: 0 0 16px 0;
                line-height: 1.4;
            }
            .score-badge {
                display: inline-block;
                padding: 8px 16px;
                border-radius: 9999px;
                font-weight: 700;
                font-size: 0.9rem;
                margin-bottom: 24px;
                border: 1px solid;
            }
            .score-dangerous {
                background-color: rgba(248, 113, 113, 0.15);
                color: #f87171;
                border-color: rgba(248, 113, 113, 0.3);
            }
            .score-suspicious {
                background-color: rgba(251, 191, 36, 0.15);
                color: #fbbf24;
                border-color: rgba(251, 191, 36, 0.3);
            }
            .info-panel {
                background: rgba(15, 23, 42, 0.5);
                border: 1px solid rgba(255, 255, 255, 0.05);
                border-radius: 10px;
                padding: 18px;
                margin-bottom: 28px;
                text-align: left;
                font-size: 0.9rem;
                box-sizing: border-box;
            }
            .info-panel-title {
                font-weight: 700;
                color: #f8fafc;
                margin-bottom: 8px;
            }
            .info-list {
                margin: 0;
                padding-left: 20px;
                line-height: 1.7;
                color: #cbd5e1;
            }
            .info-text-suspicious {
                color: #cbd5e1;
                line-height: 1.6;
                margin: 0;
            }
            .btn {
                width: 100%;
                padding: 12px 20px;
                border-radius: 8px;
                font-size: 0.95rem;
                font-weight: 700;
                cursor: pointer;
                border: none;
                transition: all 0.2s ease;
                box-sizing: border-box;
                display: block;
                margin-bottom: 12px;
            }
            .btn:active {
                transform: scale(0.98);
            }
            .btn-primary {
                background-color: #10b981; /* Safe Green */
                color: #ffffff;
            }
            .btn-primary:hover {
                background-color: #059669;
                box-shadow: 0 0 12px rgba(16, 185, 129, 0.3);
            }
            .btn-secondary {
                background-color: rgba(255, 255, 255, 0.05);
                color: #94a3b8;
                border: 1px solid rgba(255, 255, 255, 0.08);
            }
            .btn-secondary:hover {
                background-color: rgba(255, 255, 255, 0.08);
                color: #f8fafc;
            }
        `;

        // Create main HTML elements inside shadow
        const wrapper = document.createElement('div');
        wrapper.className = 'overlay-wrapper';

        const card = document.createElement('div');
        card.className = 'card';

        const isDangerous = classification === 'Dangerous';
        
        card.innerHTML = `
            <span class="icon">${isDangerous ? '🚨' : '⚠️'}</span>
            <h1 class="title ${isDangerous ? 'title-dangerous' : 'title-suspicious'}">
                ${isDangerous ? 'DANGEROUS WEBSITE' : 'SUSPICIOUS WEBSITE'}
            </h1>
            <p class="subtitle">
                ${isDangerous 
                    ? 'This website has been detected as potentially dangerous. Access has been restricted to prevent phishing attacks.' 
                    : 'This website contains suspicious URL patterns. Please review carefully before proceeding.'}
            </p>
            
            <div class="score-badge ${isDangerous ? 'score-dangerous' : 'score-suspicious'}">
                Safety Score: ${score}/100
            </div>

            <div class="info-panel">
                ${isDangerous ? `
                    <div class="info-panel-title">Do NOT enter:</div>
                    <ul class="info-list">
                        <li>Passwords</li>
                        <li>Banking information / OTPs</li>
                        <li>Credit card details</li>
                        <li>Personal sensitive information</li>
                    </ul>
                ` : `
                    <p class="info-text-suspicious">
                        This site has suspicious characteristics. Please verify that the domain name is authentic before entering credentials.
                    </p>
                `}
            </div>

            <button id="goBackBtn" class="btn btn-primary">
                ${isDangerous ? 'Go Back to Safety' : 'Go Back'}
            </button>
            <button id="continueBtn" class="btn btn-secondary">
                ${isDangerous ? 'Continue Anyway' : 'Continue'}
            </button>
        `;

        shadowRoot.appendChild(style);
        wrapper.appendChild(card);
        shadowRoot.appendChild(wrapper);

        // Event listeners inside shadow DOM
        const goBackBtn = card.querySelector('#goBackBtn');
        const continueBtn = card.querySelector('#continueBtn');

        goBackBtn.addEventListener('click', () => {
            if (document.referrer) {
                window.history.back();
            } else {
                chrome.runtime.sendMessage({ action: 'closeTab' }, (response) => {
                    // Fallback in case messaging fails or tab cannot close
                    if (chrome.runtime.lastError || !response || !response.success) {
                        window.location.href = 'https://www.google.com';
                    }
                });
            }
        });

        continueBtn.addEventListener('click', () => {
            // Tell service worker to bypass this URL
            chrome.runtime.sendMessage({ action: 'bypassUrl', url: url }, (response) => {
                if (response && response.success) {
                    overlayContainer.remove();
                }
            });
        });

        // Append overlay container to the document body when available
        const appendOverlay = () => {
            if (document.body) {
                document.body.appendChild(overlayContainer);
            } else {
                setTimeout(appendOverlay, 10);
            }
        };
        appendOverlay();
    }
})();
