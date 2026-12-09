document.addEventListener('DOMContentLoaded', () => {
    // Parse URL parameter
    const urlParams = new URLSearchParams(window.location.search);
    const targetUrl = urlParams.get('url');

    const loaderSection = document.getElementById('loaderSection');
    const loaderUrl = document.getElementById('loaderUrl');
    const warningSection = document.getElementById('warningSection');
    
    const warningIcon = document.getElementById('warningIcon');
    const warningTitle = document.getElementById('warningTitle');
    const warningSubtitle = document.getElementById('warningSubtitle');
    const scoreBadge = document.getElementById('scoreBadge');
    const infoBox = document.getElementById('infoBox');
    
    const primaryBtn = document.getElementById('primaryBtn');
    const secondaryBtn = document.getElementById('secondaryBtn');
    const tertiaryBtn = document.getElementById('tertiaryBtn');
    const dangerousRiskArea = document.getElementById('dangerousRiskArea');
    const riskLink = document.getElementById('riskLink');

    // Modal elements
    const reporterModal = document.getElementById('reporterModal');
    const closeModalBtn = document.getElementById('closeModalBtn');
    const submitReportBtn = document.getElementById('submitReportBtn');
    const modalName = document.getElementById('modalName');
    const modalEmail = document.getElementById('modalEmail');
    const modalPhone = document.getElementById('modalPhone');
    const modalSuccess = document.getElementById('modalSuccess');

    if (!targetUrl) {
        loaderSection.innerHTML = '<span class="warning-icon">❌</span><h3 style="margin-top:10px;">Invalid Parameters</h3><p class="warning-subtitle">No URL specified for verification.</p>';
        return;
    }

    loaderUrl.textContent = targetUrl;

    // Call background service worker to check safety
    chrome.runtime.sendMessage({
        action: 'checkUrl',
        url: targetUrl,
        forceFresh: false
    }, (response) => {
        if (chrome.runtime.lastError || !response) {
            handleServerOffline();
            return;
        }

        if (response.success) {
            const score = response.score;
            
            // Classification:
            // 90-100 = Safe (Automatically bypass warning)
            // 50-89 = Suspicious (Orange warn page)
            // 0-49 = Dangerous (Red block page)
            if (score >= 90) {
                chrome.runtime.sendMessage({
                    action: 'cacheSafe',
                    url: targetUrl,
                    score: score
                }, () => {
                    window.location.replace(targetUrl);
                });
            } else if (score >= 50) {
                showSuspiciousWarning(targetUrl, score);
            } else {
                showDangerousBlock(targetUrl, score);
            }
        } else {
            if (response.error === 'offline') {
                handleServerOffline();
            } else {
                showApiError();
            }
        }
    });

    // Display Suspicious Interstitial Page
    function showSuspiciousWarning(url, score) {
        loaderSection.classList.add('hidden');
        warningSection.classList.remove('hidden');

        warningIcon.textContent = '⚠️';
        warningTitle.textContent = 'SUSPICIOUS WEBSITE';
        warningTitle.className = 'warning-title suspicious';
        warningSubtitle.textContent = 'This website contains suspicious URL characteristics. For your safety, we recommend that you do not continue.';
        
        scoreBadge.textContent = `Safety Score: ${score}/100`;
        scoreBadge.className = 'warning-score-badge suspicious';

        infoBox.innerHTML = `
            <div class="warning-info-box-desc">
                Phishing detection algorithms indicate matching patterns to fake log-in forms, credit card collection, or deceptive links. Please review the URL carefully.
            </div>
        `;

        primaryBtn.textContent = 'Go Back to Safety';
        primaryBtn.addEventListener('click', goBack);

        secondaryBtn.textContent = 'Report Website';
        secondaryBtn.addEventListener('click', openReportModal);

        tertiaryBtn.classList.remove('hidden');
        tertiaryBtn.textContent = 'Continue Anyway';
        tertiaryBtn.addEventListener('click', () => {
            if (confirm("Are you sure you want to bypass this warning and proceed to this suspicious website?")) {
                bypassAndRedirect(url);
            }
        });

        dangerousRiskArea.classList.add('hidden');
    }

    // Display Dangerous Blocking Page
    function showDangerousBlock(url, score) {
        loaderSection.classList.add('hidden');
        warningSection.classList.remove('hidden');

        warningIcon.textContent = '🚨';
        warningTitle.textContent = 'DANGEROUS WEBSITE DETECTED';
        warningTitle.className = 'warning-title dangerous';
        warningSubtitle.textContent = 'This website has been identified as potentially dangerous. Access has been restricted to prevent phishing attacks.';
        
        scoreBadge.textContent = `Safety Score: ${score}/100`;
        scoreBadge.className = 'warning-score-badge dangerous';

        infoBox.innerHTML = `
            <div class="warning-info-box-title">DO NOT:</div>
            <ul class="warning-info-box-list">
                <li>Enter your password</li>
                <li>Enter banking details</li>
                <li>Enter OTP / security pins</li>
                <li>Enter credit/debit card details</li>
                <li>Download unknown files</li>
                <li>Provide personal information</li>
            </ul>
        `;

        primaryBtn.textContent = 'Go Back to Safety';
        primaryBtn.className = 'btn btn-success'; // Safe green
        primaryBtn.addEventListener('click', goBack);

        secondaryBtn.textContent = 'Report to Cyber Crime';
        secondaryBtn.className = 'btn btn-primary'; // Primary action
        secondaryBtn.addEventListener('click', openReportModal);

        tertiaryBtn.classList.add('hidden');

        dangerousRiskArea.classList.remove('hidden');
        riskLink.addEventListener('click', () => {
            const doubleCheck = confirm("🚨 CRITICAL WARNING: Proceeding to a dangerous website exposes you to identity theft and malware. Are you absolutely certain you want to proceed?");
            if (doubleCheck) {
                bypassAndRedirect(url);
            }
        });
    }

    // Handle FastAPI Backend Server Offline
    function healthiestServerFallbackText() {
        return `cd backend\nuvicorn main:app --reload`;
    }

    function handleServerOffline() {
        loaderSection.classList.add('hidden');
        warningSection.classList.remove('hidden');

        warningIcon.textContent = '🔌';
        warningTitle.textContent = 'CONNECTION ERROR';
        warningTitle.className = 'warning-title suspicious';
        warningSubtitle.textContent = 'Cannot connect to the phishing analysis backend server. Verification is unavailable.';

        scoreBadge.textContent = 'Safety Score: --/100';
        scoreBadge.className = 'warning-score-badge suspicious';

        infoBox.innerHTML = `
            <div class="warning-info-box-title">Start the FastAPI server:</div>
            <pre style="margin-top:6px; background:rgba(0,0,0,0.25); padding:8px; border-radius:6px; font-family:monospace; font-size:0.8rem; overflow-x:auto;">${healthiestServerFallbackText()}</pre>
        `;

        primaryBtn.textContent = 'Go Back to Safety';
        primaryBtn.addEventListener('click', goBack);

        secondaryBtn.textContent = 'Proceed Anyway (Bypass Check)';
        secondaryBtn.addEventListener('click', () => {
            bypassAndRedirect(targetUrl);
        });
    }

    // Display General API Parsing Error
    function showApiError() {
        loaderSection.classList.add('hidden');
        warningSection.classList.remove('hidden');

        warningIcon.textContent = '⚠️';
        warningTitle.textContent = 'VERIFICATION ERROR';
        warningSubtitle.textContent = 'Unable to analyze this website due to an internal API error.';
        scoreBadge.textContent = 'Safety Score: --/100';

        infoBox.innerHTML = `
            <div class="warning-info-box-desc">
                The phishing prediction pipeline returned an invalid response. You can continue or return to safety.
            </div>
        `;

        primaryBtn.textContent = 'Go Back';
        primaryBtn.addEventListener('click', goBack);

        secondaryBtn.textContent = 'Report Website';
        secondaryBtn.addEventListener('click', openReportModal);

        tertiaryBtn.classList.remove('hidden');
        tertiaryBtn.textContent = 'Continue';
        tertiaryBtn.addEventListener('click', () => {
            bypassAndRedirect(targetUrl);
        });
    }

    // Action: Go Back
    function goBack() {
        if (document.referrer && !document.referrer.startsWith(chrome.runtime.getURL(''))) {
            window.history.back();
        } else {
            chrome.runtime.sendMessage({ action: 'closeTab' }, (response) => {
                if (chrome.runtime.lastError || !response || !response.success) {
                    window.location.href = 'https://www.google.com';
                }
            });
        }
    }

    // Action: Whitelist site and redirect
    function bypassAndRedirect(url) {
        chrome.runtime.sendMessage({
            action: 'bypassUrl',
            url: url
        }, (response) => {
            if (response && response.success) {
                window.location.replace(url);
            }
        });
    }

    // --- REPORT MODAL INTERACTION ---
    
    // Modal Form Elements
    const modalThreatType = document.getElementById('modalThreatType');
    const modalContent = document.getElementById('modalContent');
    const modalReason = document.getElementById('modalReason');
    const modalDescription = document.getElementById('modalDescription');

    function openReportModal() {
        modalSuccess.classList.add('hidden');
        
        // Pre-fill reporting details
        modalThreatType.value = 'url';
        modalContent.value = targetUrl;
        modalReason.value = 'False negative website block warning';
        modalDescription.value = `User reported classification discrepancy for website: ${targetUrl} (Safety Score returned was: ${scoreBadge.textContent || 'N/A'})`;
        
        reporterModal.classList.remove('hidden');
    }

    closeModalBtn.addEventListener('click', () => {
        reporterModal.classList.add('hidden');
    });

    // Helper validation functions
    function validateEmail(email) {
        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    }

    // Phone validation
    function validatePhone(phone) {
        const clean = phone.replace(/[\s\-\(\)\+]/g, '');
        return clean.length >= 10 && clean.length <= 15 && /^\d+$/.test(clean);
    }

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
            reporter_info: 'Chrome Extension Interstitial Warning'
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
