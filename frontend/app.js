// API Base URL
const API_BASE_URL = 'http://127.0.0.1:8000';

// DOM Elements
const contentInput = document.getElementById('contentInput');
const checkBtn = document.getElementById('checkBtn');
const resultCard = document.getElementById('resultCard');
const scoreCircle = document.getElementById('scoreCircle');
const scoreValue = document.getElementById('scoreValue');
const classificationText = document.getElementById('classificationText');
const explanationText = document.getElementById('explanationText');
const analyzedContentSpan = document.getElementById('analyzedContent');
const tabBtns = document.querySelectorAll('.tab-btn');

const reportActionBox = document.getElementById('reportActionBox');
const reportBtn = document.getElementById('reportBtn');
const reportMessage = document.getElementById('reportMessage');

const reporterModal = document.getElementById('reporterModal');
const closeModalBtn = document.getElementById('closeModalBtn');
const submitReportBtn = document.getElementById('submitReportBtn');

// Modal Form Elements
const modalName = document.getElementById('modalName');
const modalEmail = document.getElementById('modalEmail');
const modalPhone = document.getElementById('modalPhone');
const modalThreatType = document.getElementById('modalThreatType');
const modalContent = document.getElementById('modalContent');
const modalReason = document.getElementById('modalReason');
const modalDescription = document.getElementById('modalDescription');

let currentMode = 'url';
let lastCheckedContent = '';
let lastCheckedType = 'url';

// Tab Placeholders mapping
const placeholders = {
    url: 'Enter URL here (e.g., https://example.com)',
    email: 'Paste the suspicious email contents here...',
    sms: 'Paste the suspicious SMS text here...'
};

// Tab Switching Logic
tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        // Remove active class from all buttons
        tabBtns.forEach(b => b.classList.remove('active'));
        // Add active class to clicked button
        btn.classList.add('active');
        
        currentMode = btn.dataset.type || 'url';
        if (contentInput) {
            contentInput.placeholder = placeholders[currentMode] || placeholders.url;
            contentInput.focus();
        }
    });
});

// Check / Analyze Event
checkBtn.addEventListener('click', async () => {
    if (!contentInput) return;
    const content = contentInput.value.trim();
    
    if (!content) {
        alert(`Please enter some ${currentMode.toUpperCase()} to check.`);
        contentInput.focus();
        return;
    }

    // Reset UI state
    resultCard.classList.add('hidden');
    reportActionBox.classList.add('hidden');
    reportMessage.classList.add('hidden');
    resultCard.className = 'result-card hidden'; // remove previous status classes
    checkBtn.textContent = 'Analyzing...';
    checkBtn.disabled = true;

    try {
        const response = await fetch(`${API_BASE_URL}/predict`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content: content, type: currentMode })
        });
        
        if (!response.ok) {
            let errorMsg = "API request failed";
            try {
                const errData = await response.json();
                errorMsg = errData.detail || errorMsg;
            } catch (e) {}
            throw new Error(errorMsg);
        }
        
        const data = await response.json();
        
        // Update variables
        lastCheckedContent = content;
        lastCheckedType = currentMode;
        
        // Display results
        scoreValue.textContent = data.score;
        classificationText.textContent = data.result;
        if (explanationText) {
            explanationText.textContent = data.explanation || "No details provided.";
        }
        
        // Truncate display content if too long
        analyzedContentSpan.textContent = content.length > 80 ? content.substring(0, 80) + "..." : content;
        
        // Apply color coding based on classification (Thresholds: Safe >= 90, Suspicious >= 50, Dangerous < 50)
        if (data.result === 'Safe') {
            resultCard.classList.add('status-safe');
        } else if (data.result === 'Suspicious') {
            resultCard.classList.add('status-suspicious');
        } else {
            resultCard.classList.add('status-dangerous');
        }
        
        // Unhide result card and action box
        resultCard.classList.remove('hidden');
        reportActionBox.classList.remove('hidden');

    } catch (error) {
        console.error("Error checking content:", error);
        alert(error.message || "Failed to connect to the backend server. Please make sure the FastAPI server is running.");
    } finally {
        checkBtn.textContent = 'Analyze';
        checkBtn.disabled = false;
    }
});

// Open Modal Event and Auto-fill
reportBtn.addEventListener('click', () => {
    // Automatically fill threat details from the check results
    if (modalThreatType) modalThreatType.value = lastCheckedType;
    if (modalContent) modalContent.value = lastCheckedContent;
    if (modalReason) modalReason.value = `User flagged ${classificationText.textContent || 'suspicious'} content`;
    if (modalDescription) modalDescription.value = `Safety score returned was: ${scoreValue.textContent || 'N/A'}/100.`;
    
    reporterModal.classList.remove('hidden');
});

// Close Modal Event
closeModalBtn.addEventListener('click', () => {
    reporterModal.classList.add('hidden');
});

// Close Modal on backdrop click
reporterModal.addEventListener('click', (e) => {
    if (e.target === reporterModal) {
        reporterModal.classList.add('hidden');
    }
});

// Helper validation functions
function validateEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validatePhone(phone) {
    const clean = phone.replace(/[\s\-\(\)\+]/g, '');
    return clean.length >= 10 && clean.length <= 15 && /^\d+$/.test(clean);
}

// Submit Report Feedback Event
submitReportBtn.addEventListener('click', async () => {
    const name = modalName.value.trim();
    const email = modalEmail.value.trim();
    const phone = modalPhone.value.trim();
    const threatType = modalThreatType ? modalThreatType.value : lastCheckedType;
    const repContent = modalContent ? modalContent.value.trim() : lastCheckedContent;
    const reason = modalReason ? modalReason.value.trim() : 'Manual Flag';
    const desc = modalDescription ? modalDescription.value.trim() : '';

    // Field Validations
    if (!name) {
        alert("Please enter your Full Name.");
        modalName.focus();
        return;
    }
    if (!email || !validateEmail(email)) {
        alert("Please enter a valid Email Address.");
        modalEmail.focus();
        return;
    }
    if (!phone || !validatePhone(phone)) {
        alert("Please enter a valid Phone Number (minimum 10 digits).");
        modalPhone.focus();
        return;
    }
    if (!repContent) {
        alert("Reported content/URL cannot be empty.");
        if (modalContent) modalContent.focus();
        return;
    }
    if (!reason) {
        alert("Please specify the reason for reporting.");
        if (modalReason) modalReason.focus();
        return;
    }
    if (!desc) {
        alert("Please enter a description for the threat.");
        if (modalDescription) modalDescription.focus();
        return;
    }

    submitReportBtn.disabled = true;
    submitReportBtn.textContent = 'Reporting...';
    
    let reporterInfoParts = [];
    reporterInfoParts.push(`Name: ${name}`);
    reporterInfoParts.push(`Email: ${email}`);
    reporterInfoParts.push(`Phone: ${phone}`);
    const reporterInfo = reporterInfoParts.join(', ');

    try {
        const response = await fetch(`${API_BASE_URL}/report`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                content: repContent, 
                type: threatType,
                reporter_info: reporterInfo,
                name: name,
                email: email,
                phone: phone,
                reason: reason,
                description: desc
            })
        });
        
        if (!response.ok) {
            const errData = await response.json();
            throw new Error(errData.detail || "Failed to submit report.");
        }
        
        // Show success message
        reporterModal.classList.add('hidden');
        reportActionBox.classList.add('hidden');
        reportMessage.textContent = 'Threat reported successfully to cyber authorities. Thank you!';
        reportMessage.style.color = 'var(--safe-color)';
        reportMessage.classList.remove('hidden');

        // Clear modal contact inputs
        modalName.value = '';
        modalEmail.value = '';
        modalPhone.value = '';
        if (modalContent) modalContent.value = '';
        if (modalReason) modalReason.value = '';
        if (modalDescription) modalDescription.value = '';

    } catch (error) {
        console.error("Error reporting content:", error);
        alert(error.message || "Failed to submit the report.");
    } finally {
        submitReportBtn.disabled = false;
        submitReportBtn.textContent = 'Confirm & Submit Report';
    }
});

// Let Shift+Enter insert newline, regular Enter submit
if (contentInput) {
    contentInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            checkBtn.click();
        }
    });
}
