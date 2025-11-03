// Web Vulnerability Scanner Script

// DOM Elements
const scanUrl = document.getElementById('scanUrl');
const scanBtn = document.getElementById('scanBtn');
const resultsDiv = document.getElementById('results');

// Scan website for vulnerabilities
function scanWebsite() {
  const url = scanUrl.value.trim();

  if (!url) {
    showResults('<p style="color: #ff4444; text-align: center;">Please enter a valid URL</p>');
    return;
  }

  // Basic URL validation
  try {
    new URL(url);
  } catch (e) {
    showResults('<p style="color: #ff4444; text-align: center;">Invalid URL format</p>');
    return;
  }

  // Show loading
  showResults('<p style="color: var(--gray); text-align: center;">Scanning...</p>');

  // Simulate scanning delay
  setTimeout(() => {
    performScan(url);
  }, 1000);
}

// Perform the actual scan
function performScan(url) {
  let securityIssues = [];
  let securityGood = [];

  // Basic URL validation
  let urlObj;
  try {
    urlObj = new URL(url);
  } catch (e) {
    showResults('<p style="color: #ff4444; text-align: center;">Invalid URL format</p>');
    return;
  }

  // 1. HTTPS Check
  if (urlObj.protocol !== 'https:') {
    securityIssues.push({
      type: 'Insecure Protocol',
      description: 'Website uses HTTP instead of HTTPS - data transmission is not encrypted',
      severity: 'High'
    });
  } else {
    securityGood.push({
      type: 'Secure Protocol',
      description: 'Website uses HTTPS for encrypted data transmission',
      severity: 'Good'
    });
  }

  // 2. URL Pattern Analysis for common vulnerabilities
  if (/'|("|;)|(\b(union|select|insert|update|delete|drop|create|alter)\b)/i.test(url)) {
    securityIssues.push({
      type: 'SQL Injection',
      description: 'Potential SQL injection patterns detected in URL parameters',
      severity: 'High'
    });
  }

  if (/[<>"'&]/i.test(url)) {
    securityIssues.push({
      type: 'Cross-Site Scripting (XSS)',
      description: 'Potential XSS patterns detected in URL',
      severity: 'High'
    });
  }

  if (/\.\./.test(url)) {
    securityIssues.push({
      type: 'Directory Traversal',
      description: 'Directory traversal patterns detected - potential path manipulation',
      severity: 'Medium'
    });
  }

  if (/[;&|`$()]/i.test(url)) {
    securityIssues.push({
      type: 'Command Injection',
      description: 'Potential command injection patterns detected',
      severity: 'High'
    });
  }

  // 3. Try to fetch security headers (with timeout)
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 10000); // 10 second timeout

  fetch(url, {
    method: 'HEAD',
    mode: 'no-cors',
    signal: controller.signal
  })
  .then(response => {
    clearTimeout(timeoutId);

    // Check for basic security headers
    const headers = response.headers;

    // Content Security Policy
    if (!headers.get('content-security-policy') && !headers.get('content-security-policy-report-only')) {
      securityIssues.push({
        type: 'Missing CSP',
        description: 'No Content Security Policy header found - vulnerable to XSS attacks',
        severity: 'Medium'
      });
    } else {
      securityGood.push({
        type: 'Content Security Policy',
        description: 'CSP header present for XSS protection',
        severity: 'Good'
      });
    }

    // HSTS
    if (!headers.get('strict-transport-security')) {
      securityIssues.push({
        type: 'Missing HSTS',
        description: 'No HTTP Strict Transport Security header - vulnerable to protocol downgrade attacks',
        severity: 'Medium'
      });
    } else {
      securityGood.push({
        type: 'HTTP Strict Transport Security',
        description: 'HSTS header present for HTTPS enforcement',
        severity: 'Good'
      });
    }

    // X-Frame-Options
    if (!headers.get('x-frame-options')) {
      securityIssues.push({
        type: 'Missing X-Frame-Options',
        description: 'No X-Frame-Options header - vulnerable to clickjacking attacks',
        severity: 'Low'
      });
    } else {
      securityGood.push({
        type: 'X-Frame-Options',
        description: 'X-Frame-Options header present for clickjacking protection',
        severity: 'Good'
      });
    }

    // X-Content-Type-Options
    if (!headers.get('x-content-type-options')) {
      securityIssues.push({
        type: 'Missing X-Content-Type-Options',
        description: 'No X-Content-Type-Options header - vulnerable to MIME type confusion',
        severity: 'Low'
      });
    } else {
      securityGood.push({
        type: 'X-Content-Type-Options',
        description: 'X-Content-Type-Options header present for MIME type protection',
        severity: 'Good'
      });
    }

    // Referrer Policy
    if (!headers.get('referrer-policy')) {
      securityIssues.push({
        type: 'Missing Referrer Policy',
        description: 'No Referrer Policy header - referrer information may leak',
        severity: 'Low'
      });
    } else {
      securityGood.push({
        type: 'Referrer Policy',
        description: 'Referrer Policy header present for privacy protection',
        severity: 'Good'
      });
    }

    displayResults(securityIssues, securityGood);
  })
  .catch(error => {
    clearTimeout(timeoutId);
    if (error.name === 'AbortError') {
      securityIssues.push({
        type: 'Timeout',
        description: 'Scan timed out - website may be slow or unresponsive',
        severity: 'Info'
      });
    } else {
      securityIssues.push({
        type: 'Connection Error',
        description: 'Could not connect to website - check network or CORS restrictions',
        severity: 'Info'
      });
    }
    displayResults(securityIssues, securityGood);
  });
}

// Display scan results
function displayResults(issues, good) {
  let html = '';

  if (issues.length > 0) {
    html += '<h4 style="color: #ff4444; margin-bottom: 15px;">⚠️ Security Issues Found:</h4>';
    issues.forEach(issue => {
      const severityColor = issue.severity === 'High' ? '#ff4444' :
                           issue.severity === 'Medium' ? '#ff8800' :
                           issue.severity === 'Low' ? '#ffff00' : '#888';
      html += `
        <div class="vulnerability">
          <h4>${issue.type} <span style="color: ${severityColor};">(${issue.severity})</span></h4>
          <p>${issue.description}</p>
        </div>
      `;
    });
  }

  if (good.length > 0) {
    html += '<h4 style="color: #00ff00; margin: 20px 0 15px 0;">✅ Security Best Practices:</h4>';
    good.forEach(item => {
      html += `
        <div class="security-good">
          <h4 style="color: #00ff00;">${item.type}</h4>
          <p>${item.description}</p>
        </div>
      `;
    });
  }

  if (issues.length === 0 && good.length === 0) {
    html = '<p class="safe">No security issues detected in basic scan.</p>';
  }

  html += `
    <div style="margin-top: 20px; padding: 15px; background: rgba(255,255,255,0.1); border-radius: 8px; font-size: 0.9em;">
      <strong>📋 Important Note:</strong> This is a basic security scanner that performs surface-level checks.
      For comprehensive security testing, use professional tools like OWASP ZAP, Burp Suite, or Nessus.
      This tool does not perform deep penetration testing or exploit verification.
    </div>
  `;

  showResults(html);
}

// Show results in the results div
function showResults(html) {
  resultsDiv.innerHTML = html;
}

// Event listeners
scanBtn.addEventListener('click', scanWebsite);

// Allow scanning on Enter key
scanUrl.addEventListener('keypress', (e) => {
  if (e.key === 'Enter') {
    scanWebsite();
  }
});

// Initialize
scanUrl.focus();