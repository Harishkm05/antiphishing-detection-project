// Memory cache for analyzed URLs
const predictionCache = {};
const BACKEND_URL = 'http://127.0.0.1:8000';

// Helper: Extract hostname from URL
function getHostname(url) {
    try {
        return new URL(url).hostname;
    } catch (e) {
        return '';
    }
}

// Helper: Validate if URL is a standard web page (HTTP/HTTPS only)
function isValidUrl(url) {
    if (!url) return false;
    try {
        const parsed = new URL(url);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch (e) {
        return false;
    }
}

// Perform FastAPI ML prediction fetch
async function fetchPrediction(url) {
    try {
        const response = await fetch(`${BACKEND_URL}/predict`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                content: url,
                type: 'url'
            })
        });

        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }

        return await response.json();
    } catch (error) {
        console.error('Error fetching prediction:', error);
        return { error: 'offline' };
    }
}

// Intercept navigations before the browser connects to the target website
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    // Only intercept main frame navigation (top-level page loads)
    if (details.frameId !== 0) return;
    
    const url = details.url;
    if (!isValidUrl(url)) return;

    // Ignore extension pages (like warning.html, popup.html)
    const extensionOrigin = chrome.runtime.getURL('');
    if (url.startsWith(extensionOrigin)) return;

    const hostname = getHostname(url);

    // 1. Check if the site is bypassed/whitelisted by the user
    const isBypassed = await checkIsBypassed(hostname);
    if (isBypassed) return;

    // 2. Check if the URL is cached as SAFE
    if (predictionCache[url]) {
        const safety = predictionCache[url];
        if (safety.success && safety.score >= 90) {
            // Already analyzed and confirmed SAFE. Let navigation proceed.
            return;
        }
    }

    // 3. Intercept: Redirect the browser to the secure warning page
    // The warning page will show a loading indicator, query the backend, 
    // and either show block alerts or transparently redirect back to the URL.
    const warningUrl = chrome.runtime.getURL(`warning.html?url=${encodeURIComponent(url)}`);
    chrome.tabs.update(details.tabId, { url: warningUrl });
});

// Helper: Check if domain is in bypassed list
function checkIsBypassed(hostname) {
    return new Promise((resolve) => {
        chrome.storage.local.get(['bypassed_hosts'], (result) => {
            const list = result.bypassed_hosts || {};
            resolve(!!list[hostname]);
        });
    });
}

// Helper: Add domain to bypassed list
function addBypassHost(hostname) {
    return new Promise((resolve) => {
        chrome.storage.local.get(['bypassed_hosts'], (result) => {
            const list = result.bypassed_hosts || {};
            list[hostname] = true;
            chrome.storage.local.set({ bypassed_hosts: list }, () => {
                resolve();
            });
        });
    });
}

// Handle message passing between popup.js, warning.js, report.js
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'checkUrl') {
        // Query the cache or perform fetch
        const url = request.url;
        
        if (!request.forceFresh && predictionCache[url]) {
            sendResponse(predictionCache[url]);
            return;
        }

        fetchPrediction(url).then(prediction => {
            if (prediction.error) {
                sendResponse({ success: false, error: prediction.error });
            } else {
                predictionCache[url] = {
                    success: true,
                    score: prediction.score,
                    status: prediction.result, // Safe, Suspicious, Dangerous
                    timestamp: Date.now()
                };
                sendResponse(predictionCache[url]);
            }
        });
        return true; // Keep channel open for async response
    }

    if (request.action === 'cacheSafe') {
        // Explicitly cache a URL as SAFE from warning.js prediction
        predictionCache[request.url] = {
            success: true,
            score: request.score,
            status: 'Safe',
            timestamp: Date.now()
        };
        sendResponse({ success: true });
        return true;
    }

    if (request.action === 'bypassUrl') {
        const hostname = getHostname(request.url);
        addBypassHost(hostname).then(() => {
            sendResponse({ success: true });
        });
        return true;
    }

    if (request.action === 'checkBypassed') {
        const hostname = getHostname(request.url);
        checkIsBypassed(hostname).then(bypassed => {
            sendResponse({ bypassed });
        });
        return true;
    }

    if (request.action === 'closeTab' && sender.tab) {
        chrome.tabs.remove(sender.tab.id);
        sendResponse({ success: true });
        return true;
    }

    if (request.action === 'reportUrl') {
        // Post detailed cybercrime report
        fetch(`${BACKEND_URL}/report`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                content: request.url || request.content,
                type: request.type || 'url',
                name: request.name,
                phone: request.phone,
                email: request.email,
                reason: request.reason,
                description: request.description,
                reporter_info: request.reporter_info || 'Chrome Extension'
            })
        })
        .then(response => {
            if (response.ok) {
                sendResponse({ success: true });
            } else {
                sendResponse({ success: false });
            }
        })
        .catch(err => {
            console.error('Error submitting Cybercrime report:', err);
            sendResponse({ success: false });
        });
        return true;
    }
});
