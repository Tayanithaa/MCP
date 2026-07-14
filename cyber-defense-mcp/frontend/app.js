document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('investigate-form');
    const ipInput = document.getElementById('ip-input');
    const logInput = document.getElementById('log-input');
    const submitBtn = document.getElementById('submit-btn');
    const btnText = document.querySelector('.btn-text');
    const spinner = document.getElementById('loading-spinner');
    
    const placeholderState = document.getElementById('placeholder-state');
    const reportContent = document.getElementById('report-content');
    const reportText = document.getElementById('report-text');
    const severityBadge = document.getElementById('severity-badge');
    const rawFindings = document.getElementById('raw-findings');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const ip = ipInput.value.trim();
        const logContent = logInput.value.trim();

        if (!ip && !logContent) {
            alert('Please provide an IP address or log content.');
            return;
        }

        // Set Loading State
        submitBtn.disabled = true;
        btnText.textContent = 'Investigating...';
        spinner.style.display = 'block';
        placeholderState.style.display = 'none';
        reportContent.style.display = 'none';

        try {
            const response = await fetch('/api/investigate', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    ip: ip || null,
                    log_content: logContent || null
                })
            });

            if (!response.ok) {
                const errData = await response.json();
                throw new Error(errData.detail || 'Failed to analyze.');
            }

            const data = await response.json();
            displayResults(data);
        } catch (error) {
            alert(`Error: ${error.message}`);
            placeholderState.style.display = 'flex';
        } finally {
            submitBtn.disabled = false;
            btnText.textContent = 'Run Investigation';
            spinner.style.display = 'none';
        }
    });

    function displayResults(data) {
        reportContent.style.display = 'block';
        
        const report = data.report || {};
        const severity = (report.severity || 'UNKNOWN').toUpperCase();
        
        severityBadge.textContent = `SEVERITY: ${severity}`;
        severityBadge.className = 'severity-badge'; // Reset classes
        
        if (['LOW'].includes(severity)) {
            severityBadge.classList.add('severity-low');
        } else if (['MEDIUM', 'MODERATE'].includes(severity)) {
            severityBadge.classList.add('severity-medium');
        } else if (['HIGH', 'CRITICAL'].includes(severity)) {
            severityBadge.classList.add('severity-high');
        }

        reportText.textContent = report.report || 'No report content available.';
        
        // Pretty print findings
        rawFindings.textContent = JSON.stringify(data.findings, null, 2);
    }
});
