const API_BASE_URL = 'http://127.0.0.1:8000';

// SECURITY CHECK
if (!sessionStorage.getItem('adminToken')) {
    window.location.href = 'admin_login.html';
}

// DOM Elements
const totalCount = document.getElementById('totalCount');
const urlCount = document.getElementById('urlCount');
const emailCount = document.getElementById('emailCount');
const smsCount = document.getElementById('smsCount');
const pendingCount = document.getElementById('pendingCount');
const resolvedCount = document.getElementById('resolvedCount');
const reportsTableBody = document.getElementById('reportsTableBody');
const logoutBtn = document.getElementById('logoutBtn');

let threatChartInstance = null; // Global reference to the Chart.js instance

if (logoutBtn) {
    logoutBtn.addEventListener('click', () => {
        sessionStorage.removeItem('adminToken');
        window.location.href = 'admin_login.html';
    });
}

// Load Dashboard Data
async function loadDashboard() {
    try {
        await Promise.all([fetchStats(), fetchReports()]);
    } catch (error) {
        console.error("Failed to load dashboard data:", error);
    }
}

// Fetch stats for the top cards
async function fetchStats() {
    const response = await fetch(`${API_BASE_URL}/reports/stats`);
    if (!response.ok) throw new Error("Failed to fetch stats");
    
    const data = await response.json();
    totalCount.textContent = data.total;
    urlCount.textContent = data.url_reports;
    emailCount.textContent = data.email_reports;
    smsCount.textContent = data.sms_reports;
    pendingCount.textContent = data.pending;
    resolvedCount.textContent = data.resolved;
}

const REPORT_TIMEZONE = 'Asia/Kolkata';
const SHORT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * Parses backend report timestamps (UTC with Z, timezone-aware ISO, or legacy naive UTC)
 * into a Date without double-applying offsets.
 */
function parseReportTimestamp(timestamp) {
    if (!timestamp) return null;
    if (timestamp instanceof Date) return timestamp;

    let normalized = String(timestamp).trim();
    if (!normalized) return null;

    if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(normalized)) {
        normalized = normalized.replace(' ', 'T');
    }

    const hasTimezone = /(Z|[+-]\d{2}:?\d{2})$/i.test(normalized);
    return new Date(hasTimezone ? normalized : `${normalized}Z`);
}

/**
 * Formats a timestamp in Indian Standard Time (Asia/Kolkata) as "31 Oct 2026" and "11:20 AM".
 */
function formatReportTimestampIST(timestamp) {
    const dateObj = parseReportTimestamp(timestamp);
    if (!dateObj || Number.isNaN(dateObj.getTime())) {
        return { dateStr: '-', timeStr: '' };
    }

    const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: REPORT_TIMEZONE,
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        hourCycle: 'h23'
    }).formatToParts(dateObj);

    const map = {};
    for (const part of parts) {
        map[part.type] = part.value;
    }

    const day = Number(map.day);
    const month = SHORT_MONTHS[Number(map.month) - 1] || '';
    const year = map.year;
    let hours = Number(map.hour) % 24;
    const minutes = String(map.minute).padStart(2, '0');
    const ampm = hours >= 12 ? 'PM' : 'AM';
    hours = hours % 12 || 12;

    return {
        dateStr: `${day} ${month} ${year}`,
        timeStr: `${hours}:${minutes} ${ampm}`
    };
}

// Fetch list of all reports
async function fetchReports() {
    const response = await fetch(`${API_BASE_URL}/reports`);
    if (!response.ok) throw new Error("Failed to fetch reports");
    
    const reports = await response.json();
    
    // Clear table body
    reportsTableBody.innerHTML = '';
    
    // Update Chart before anything otherwise empty states skip it
    updateThreatChart(reports);

    if (reports.length === 0) {
        const tr = document.createElement('tr');
        tr.innerHTML = `<td colspan="11" style="text-align: center; color: var(--text-muted);">No reports found</td>`;
        reportsTableBody.appendChild(tr);
        return;
    }
    
    // Inject rows
    reports.forEach(report => {
        const tr = document.createElement('tr');
        
        const { dateStr, timeStr } = formatReportTimestampIST(report.timestamp);
        const formattedDateHtml = `<div class="date-cell"><div>${dateStr}</div><div class="time-muted">${timeStr}</div></div>`;

        // format badge
        let badgeClass = 'badge-pending';
        if (report.status === 'resolved') badgeClass = 'badge-resolved';
        if (report.status === 'forwarded') badgeClass = 'badge-forwarded';
        
        const displayStatus = report.status.charAt(0).toUpperCase() + report.status.slice(1);
        
        // format action button (always show buttons to ensure visibility, but disable if not pending)
        let resolveDisabled = (report.status !== 'pending') ? 'disabled style="opacity: 0.5; cursor: not-allowed;"' : '';
        let forwardDisabled = (report.status !== 'pending') ? 'disabled style="opacity: 0.5; cursor: not-allowed;"' : '';
        
        let actionHtml = `
            <div class="action-cell">
                <button class="btn-resolve" onclick="resolveReport(${report.id})" ${resolveDisabled}>✓ Resolve</button>
                <button class="btn-forward" onclick="forwardReport(${report.id})" ${forwardDisabled}>↗ Forward</button>
            </div>
        `;

        const rName = report.name || 'Anonymous';
        const rPhone = report.phone || '-';
        const rEmail = report.email || '-';
        const rThreatType = (report.type || 'url').toUpperCase();
        const rContent = report.content;
        const rReason = report.reason || 'User Flag';
        const rDesc = report.description || 'No description provided';

        // Styling for threat type badge
        let threatBadgeColor = 'rgba(59, 130, 246, 0.15);color:#93c5fd;'; // URL blue
        if (rThreatType === 'EMAIL') {
            threatBadgeColor = 'rgba(16, 185, 129, 0.15);color:#6ee7b7;'; // Email green
        } else if (rThreatType === 'SMS') {
            threatBadgeColor = 'rgba(245, 158, 11, 0.15);color:#fcd34d;'; // SMS yellow
        }

        // Render URL as link, other types as plain text
        let contentHtml = '';
        if (report.type === 'url') {
            // Ensure URL starts with protocol for valid link redirection
            let redirectUrl = rContent;
            if (!rContent.startsWith('http://') && !rContent.startsWith('https://')) {
                redirectUrl = 'http://' + rContent;
            }
            contentHtml = `<a href="${redirectUrl}" target="_blank" style="color: var(--primary-hover); text-decoration: none;">${rContent}</a>`;
        } else {
            contentHtml = rContent;
        }

        tr.innerHTML = `
            <td data-label="ID">#${report.id}</td>
            <td data-label="Name">
                <div class="tooltip-wrapper has-tooltip" data-tooltip="${rName.replace(/"/g, '&quot;')}" title="${rName.replace(/"/g, '&quot;')}">
                    <div class="truncate-cell">${rName}</div>
                </div>
            </td>
            <td data-label="Phone">${rPhone}</td>
            <td data-label="Email">
                <div class="tooltip-wrapper has-tooltip" data-tooltip="${rEmail.replace(/"/g, '&quot;')}" title="${rEmail.replace(/"/g, '&quot;')}">
                    <div class="truncate-cell">${rEmail}</div>
                </div>
            </td>
            <td data-label="Threat Type"><span class="badge" style="background:${threatBadgeColor}font-weight:600;text-transform:uppercase;">${rThreatType}</span></td>
            <td data-label="Reported Content/URL">
                <div class="tooltip-wrapper has-tooltip" data-tooltip="${rContent.replace(/"/g, '&quot;')}" title="${rContent.replace(/"/g, '&quot;')}">
                    <div class="truncate-cell">${contentHtml}</div>
                </div>
            </td>
            <td data-label="Reason">
                <div class="tooltip-wrapper has-tooltip" data-tooltip="${rReason.replace(/"/g, '&quot;')}" title="${rReason.replace(/"/g, '&quot;')}">
                    <div class="truncate-cell">${rReason}</div>
                </div>
            </td>
            <td data-label="Description">
                <div class="tooltip-wrapper has-tooltip" data-tooltip="${rDesc.replace(/"/g, '&quot;')}" title="${rDesc.replace(/"/g, '&quot;')}">
                    <div class="truncate-cell">${rDesc}</div>
                </div>
            </td>
            <td data-label="Status"><span class="badge ${badgeClass}">${displayStatus}</span></td>
            <td data-label="Date">${formattedDateHtml}</td>
            <td data-label="Action">${actionHtml}</td>
        `;
        
        reportsTableBody.appendChild(tr);
    });
}

// Global resolve function
window.resolveReport = async function(id) {
    if (!confirm("Are you sure you want to mark this report as resolved?")) return;
    
    try {
        const response = await fetch(`${API_BASE_URL}/reports/resolve`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: id })
        });
        
        if (!response.ok) throw new Error("Failed to resolve report");
        
        // Reload dashboard
        loadDashboard();
        
    } catch (error) {
        console.error("Error resolving report:", error);
        alert("Failed to resolve report. Backend server may be offline.");
    }
};

// Global forward function (Simulated cybercrime forwarding)
window.forwardReport = async function(id) {
    if (!confirm("Cybercrime Forwarding – Simulation:\nAre you sure you want to transfer this report and user details securely to Cyber Crime Authorities (Simulated)?")) return;
    
    try {
        const response = await fetch(`${API_BASE_URL}/reports/forward`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: id })
        });
        
        if (!response.ok) throw new Error("Failed to forward report");
        
        alert("Cybercrime Forwarding – Simulation:\nReport details successfully transferred to authorities (Simulated).");
        
        // Reload dashboard
        loadDashboard();
        
    } catch (error) {
        console.error("Error forwarding report:", error);
        alert("Failed to forward report. Backend server may be offline.");
    }
};

// --- CHART RENDERING LOGIC ---
function updateThreatChart(reports) {
    const ctx = document.getElementById('threatChart');
    if (!ctx) return; // Canvas not found (maybe not on admin page)

    // Aggregate report types
    let counts = { url: 0, email: 0, sms: 0 };
    reports.forEach(r => {
        let typeStr = (r.type || 'url').toLowerCase();
        if (counts[typeStr] !== undefined) counts[typeStr]++;
    });

    const dataValues = [counts.url, counts.email, counts.sms];
    const isAllZero = dataValues.every(val => val === 0);

    // If chart already exists, just update data
    if (threatChartInstance) {
        threatChartInstance.data.datasets[0].data = isAllZero ? [1, 1, 1] : dataValues;
        threatChartInstance.update();
        return;
    }

    // Chart Options & Configuration
    const data = {
        labels: ['Web URL', 'Email Content', 'SMS Message'],
        datasets: [{
            label: 'Threats Detected',
            data: isAllZero ? [1, 1, 1] : dataValues, // Show uniform grey if empty
            backgroundColor: isAllZero 
                ? ['#475569', '#334155', '#1e293b'] 
                : ['#3b82f6', '#10b981', '#f59e0b'],
            borderColor: 'transparent',
            hoverOffset: 4,
            borderWidth: 0
        }]
    };

    const config = {
        type: 'doughnut',
        data: data,
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '70%', // Sleek ring depth
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94a3b8', // text-muted
                        font: {
                            family: "'Inter', sans-serif"
                        },
                        padding: 20
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            if (isAllZero) return 'No data yet';
                            return ` ${context.label}: ${context.raw} Reports`;
                        }
                    }
                }
            }
        }
    };

    // Create a new Chart instance
    threatChartInstance = new Chart(ctx, config);
}

// Auto-refresh the dashboard every 10 seconds for real-time updates
setInterval(loadDashboard, 10000);

// Initial load
loadDashboard();
