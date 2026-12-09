document.addEventListener('DOMContentLoaded', () => {
    // DOM elements
    const urlBox = document.getElementById('urlBox');
    const scoreVal = document.getElementById('scoreVal');
    const badgeVal = document.getElementById('badgeVal');
    const checkBtn = document.getElementById('checkBtn');
    const reportBtn = document.getElementById('reportBtn');
    const offlineWarning = document.getElementById('offlineWarning');
    const statusDot = document.getElementById('statusDot');
    const statusText = document.getElementById('statusText');

    // Modal elements
    const reporterModal = document.getElementById('reporterModal');
    const closeModalBtn = document.getElementById('closeModalBtn');
    const submitReportBtn = document.getElementById('submitReportBtn');
    const modalName = document.getElementById('modalName');
    const modalEmail = document.getElementById('modalEmail');
    const modalPhone = document.getElementById('modalPhone');
    const modalSuccess = document.getElementById('modalSuccess');

    let activeUrl = '';

    // Set popup UI to analyzing/connecting state
    function setAnalyzingState() {
        scoreVal.textContent = '--';
        badgeVal.textContent = 'ANALYZING';
        badgeVal.className = 'popup-badge';
        badgeVal.style.background = 'rgba(255,255,255,0.05)';
        badgeVal.style.color = 'var(--text-muted)';
        offlineWarning.classList.add('hidden');
        checkBtn.disabled = true;
        reportBtn.disabled = true;
    }

    // Set popup UI to offline state
    function setOfflineState() {
        scoreVal.textContent = '--';
        badgeVal.textContent = 'OFFLINE';
        badgeVal.className = 'popup-badge badge-dangerous';
        offlineWarning.classList.remove('hidden');
        checkBtn.disabled = false;
        reportBtn.disabled = true;
        
        statusDot.className = 'popup-status-dot';
        statusText.textContent = 'Disconnected';
    }

    // Check safety of the URL using background service
    async function checkSafety(url, forceFresh = false) {
        setAnalyzingState();
        
        if (!url || (!url.startsWith('http://') && !url.startsWith('https://'))) {
            urlBox.textContent = url || 'No URL loaded';
            scoreVal.textContent = 'N/A';
            badgeVal.textContent = 'UNSUPPORTED';
            badgeVal.className = 'popup-badge';
            badgeVal.style.background = 'rgba(255,255,255,0.05)';
            badgeVal.style.color = 'var(--text-muted)';
            checkBtn.disabled = true;
            
            statusDot.className = 'popup-status-dot active';
            statusText.textContent = 'Connected';
            return;
        }

        urlBox.textContent = url;

        chrome.runtime.sendMessage({
            action: 'checkUrl',
            url: url,
            forceFresh: forceFresh
        }, (response) => {
            if (chrome.runtime.lastError || !response) {
                setOfflineState();
                return;
            }

            if (response.success) {
                const score = response.score;
                let classification = response.status;
                
                let badgeClass = 'badge-safe';
                if (score >= 90) {
                    classification = 'SAFE';
                    badgeClass = 'badge-safe';
                } else if (score >= 50) {
                    classification = 'SUSPICIOUS';
                    badgeClass = 'badge-suspicious';
                } else {
                    classification = 'DANGEROUS';
                    badgeClass = 'badge-dangerous';
                }

                scoreVal.textContent = score;
                badgeVal.textContent = classification;
                badgeVal.className = `popup-badge ${badgeClass}`;
                
                statusDot.className = 'popup-status-dot active';
                statusText.textContent = 'Connected';
                offlineWarning.classList.add('hidden');
                
                checkBtn.disabled = false;
                reportBtn.disabled = false;
            } else {
                if (response.error === 'offline') {
                    setOfflineState();
                } else {
                    scoreVal.textContent = 'ERROR';
                    badgeVal.textContent = 'API ERROR';
                    badgeVal.className = 'popup-badge badge-dangerous';
                    checkBtn.disabled = false;
                }
            }
        });
    }

    // Get current tab URL and run check
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs && tabs.length > 0) {
            activeUrl = tabs[0].url;
            checkSafety(activeUrl);
        } else {
            urlBox.textContent = 'No active webpage';
            setAnalyzingState();
        }
    });

    // Check button click event
    checkBtn.addEventListener('click', () => {
        if (activeUrl) {
            checkSafety(activeUrl, true);
        }
    });

    // --- REPORT MODAL INTERACTION ---
    
    // Modal Form Elements
    const modalThreatType = document.getElementById('modalThreatType');
    const modalContent = document.getElementById('modalContent');
    const modalReason = document.getElementById('modalReason');
    const modalDescription = document.getElementById('modalDescription');

    // Open modal
    reportBtn.addEventListener('click', () => {
        if (activeUrl) {
            modalSuccess.classList.add('hidden');
            
            // Pre-fill reporting details
            modalThreatType.value = 'url';
            modalContent.value = activeUrl;
            modalReason.value = 'False negative website check';
            modalDescription.value = `User reported classification discrepancy for website: ${activeUrl} (Safety Score returned: ${scoreVal.textContent || 'N/A'}/100)`;
            
            reporterModal.classList.remove('hidden');
        }
    });

    // Close modal
    closeModalBtn.addEventListener('click', () => {
        reporterModal.classList.add('hidden');
    });

    // Helper validation functions
    function validateEmail(email) {
        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    }

    function validatePhone(phone) {
        const clean = phone.replace(/[\s\-\(\)\+]/g, '');
        return clean.length >= 10 && clean.length <= 15 && /^\d+$/.test(clean);
    }

    // Submit report inside modal
    submitReportBtn.addEventListener('click', () => {
        const name = modalName.value.trim();
        const email = modalEmail.value.trim();
        const phone = modalPhone.value.trim();
        const threatType = modalThreatType.value;
        const repContent = modalContent.value.trim();
        const reason = modalReason.value.trim();
        const desc = modalDescription.value.trim();

        // Field validations
        if (!name) {
            alert("Please enter your Full Name.");
            return;
        }
        if (!email || !validateEmail(email)) {
            alert("Please enter a valid Email Address.");
            return;
        }
        if (!phone || !validatePhone(phone)) {
            alert("Please enter a valid Phone Number (minimum 10 digits).");
            return;
        }
        if (!repContent) {
            alert("Reported content/URL cannot be empty.");
            return;
        }
        if (!reason) {
            alert("Please specify the reason for reporting.");
            return;
        }
        if (!desc) {
            alert("Please enter a description for the threat.");
            return;
        }

        submitReportBtn.disabled = true;
        submitReportBtn.textContent = 'Reporting...';

        chrome.runtime.sendMessage({
            action: 'reportUrl',
            url: repContent,
            type: threatType,
            name: name,
            email: email,
            phone: phone,
            reason: reason,
            description: desc,
            reporter_info: 'Chrome Extension Toolbar Popup'
        }, (response) => {
            submitReportBtn.disabled = false;
            submitReportBtn.textContent = 'Confirm & Submit Report';

            if (chrome.runtime.lastError || !response || !response.success) {
                alert("Failed to submit report. Please make sure the FastAPI server is running.");
                return;
            }

            // Success feedback
            modalSuccess.classList.remove('hidden');
            
            // Clear inputs
            modalName.value = '';
            modalEmail.value = '';
            modalPhone.value = '';
            modalContent.value = '';
            modalReason.value = '';
            modalDescription.value = '';

            // Close modal after delay
            setTimeout(() => {
                reporterModal.classList.add('hidden');
                modalSuccess.classList.add('hidden');
            }, 1500);
        });
    });
});
