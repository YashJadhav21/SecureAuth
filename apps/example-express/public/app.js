/**
 * SecureAuth SDK Frontend Demo Logic
 * Vanilla JS handling auth flows, token storage, and API interaction.
 */

// ── State ────────────────────────────────────────────────────────────────────
let accessToken = null;
let userEmail = null;

// ── DOM Elements ─────────────────────────────────────────────────────────────
const authSection = document.getElementById('auth-section');
const dashboardSection = document.getElementById('dashboard-section');

const tabs = document.querySelectorAll('.tab');
const formContainers = document.querySelectorAll('.form-container');

const loginForm = document.getElementById('login');
const registerForm = document.getElementById('register');

const notif = document.getElementById('notification');
const notifMsg = document.getElementById('notif-message');

const tokenDisplay = document.getElementById('access-token-display');
const copyBtn = document.getElementById('copy-token');
const userEmailDisplay = document.getElementById('user-email');

// Dashboard buttons
const fetchProfileBtn = document.getElementById('fetch-profile-btn');
const refreshTokenBtn = document.getElementById('refresh-token-btn');
const logoutBtn = document.getElementById('logout-btn');
const logoutAllBtn = document.getElementById('logout-all-btn');

// API Response area
const apiResponse = document.getElementById('api-response');
const responseStatus = document.getElementById('response-status');
const responseEndpoint = document.getElementById('response-endpoint');
const responseBody = document.getElementById('response-body');

// ── Initialization ───────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    // Check if we have a token in memory (or localStorage if we used it, but memory is safer for PASETO demo)
    // For a real app, you might store access tokens in memory and rely on httpOnly refresh cookies
});

// ── UI Helpers ───────────────────────────────────────────────────────────────

function showNotification(message, type = 'error') {
    notifMsg.textContent = message;
    notif.className = `notification notif-${type} show`;
    setTimeout(() => {
        notif.className = `notification notif-${type}`;
    }, 4000);
}

function switchTab(targetId) {
    tabs.forEach(t => t.classList.remove('active'));
    formContainers.forEach(fc => fc.classList.remove('active'));
    
    document.querySelector(`.tab[data-target="${targetId}"]`).classList.add('active');
    document.getElementById(`${targetId}-form`).classList.add('active');
    clearErrors();
}

tabs.forEach(tab => {
    tab.addEventListener('click', (e) => switchTab(e.target.dataset.target));
});

function clearErrors() {
    document.querySelectorAll('.error-msg').forEach(el => el.textContent = '');
    document.querySelectorAll('input').forEach(el => el.classList.remove('error-border'));
}

function showFieldErrors(fields, prefix) {
    clearErrors();
    for (const [field, message] of Object.entries(fields)) {
        const errorEl = document.getElementById(`${prefix}-${field}-error`);
        const inputEl = document.getElementById(`${prefix}-${field}`);
        if (errorEl && inputEl) {
            errorEl.textContent = message;
            inputEl.classList.add('error-border');
        }
    }
}

function setLoader(formId, isLoading) {
    const btn = document.querySelector(`#${formId} button[type="submit"]`);
    const text = btn.querySelector('.btn-text');
    const loader = btn.querySelector('.loader');
    
    if (isLoading) {
        btn.disabled = true;
        text.classList.add('hidden');
        loader.classList.remove('hidden');
    } else {
        btn.disabled = false;
        text.classList.remove('hidden');
        loader.classList.add('hidden');
    }
}

function showDashboard(token, email) {
    accessToken = token;
    userEmail = email;
    
    userEmailDisplay.textContent = email.split('@')[0];
    tokenDisplay.textContent = token.substring(0, 30) + '...' + token.substring(token.length - 10);
    
    authSection.classList.add('hidden');
    dashboardSection.classList.remove('hidden');
    apiResponse.classList.add('hidden');
}

function showAuth() {
    accessToken = null;
    userEmail = null;
    
    authSection.classList.remove('hidden');
    dashboardSection.classList.add('hidden');
    loginForm.reset();
    registerForm.reset();
}

function displayApiResponse(endpoint, status, data) {
    apiResponse.classList.remove('hidden');
    responseEndpoint.textContent = endpoint;
    
    responseStatus.textContent = `${status} ${status === 200 || status === 201 ? 'OK' : 'Error'}`;
    responseStatus.className = `status-badge status-${status >= 400 ? '400' : '200'}`;
    
    responseBody.textContent = JSON.stringify(data, null, 2);
}

// ── API Interactions ─────────────────────────────────────────────────────────

async function handleAuthSubmit(e, endpoint, formPrefix) {
    e.preventDefault();
    clearErrors();
    setLoader(e.target.id, true);

    const email = document.getElementById(`${formPrefix}-email`).value;
    const password = document.getElementById(`${formPrefix}-password`).value;

    try {
        const res = await fetch(`/auth/${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password })
        });

        const data = await res.json();

        if (res.ok) {
            showNotification(`Successfully ${endpoint}ed!`, 'success');
            showDashboard(data.accessToken, data.email || data.user?.email || email);
        } else {
            // Handle Zod Validation Errors
            if (data.error?.code === 'VALIDATION_ERROR' && data.error.fields) {
                showFieldErrors(data.error.fields, formPrefix);
            } 
            // Handle Rate Limit or other errors
            else {
                showNotification(data.error?.message || 'Authentication failed');
            }
        }
    } catch (err) {
        showNotification('Network error occurred');
    } finally {
        setLoader(e.target.id, false);
    }
}

loginForm.addEventListener('submit', (e) => handleAuthSubmit(e, 'login', 'login'));
registerForm.addEventListener('submit', (e) => handleAuthSubmit(e, 'register', 'reg'));

// Copy token
copyBtn.addEventListener('click', () => {
    if (accessToken) {
        navigator.clipboard.writeText(accessToken);
        showNotification('Token copied to clipboard', 'success');
    }
});

// Fetch Protected Profile
fetchProfileBtn.addEventListener('click', async () => {
    try {
        const res = await fetch('/api/profile', {
            headers: {
                'Authorization': `Bearer ${accessToken}`
            }
        });
        const data = await res.json();
        displayApiResponse('GET /api/profile', res.status, data);
        
        if (res.status === 401) {
            showNotification('Token expired or invalid. Try refreshing.');
        }
    } catch (err) {
        showNotification('Failed to fetch profile');
    }
});

// Force Refresh
refreshTokenBtn.addEventListener('click', async () => {
    try {
        const res = await fetch('/auth/refresh', {
            method: 'POST',
            // Cookies (refresh token) are automatically sent!
        });
        const data = await res.json();
        displayApiResponse('POST /auth/refresh', res.status, data);
        
        if (res.ok) {
            showNotification('Token refreshed successfully!', 'success');
            accessToken = data.accessToken;
            tokenDisplay.textContent = accessToken.substring(0, 30) + '...' + accessToken.substring(accessToken.length - 10);
        } else {
            showNotification('Session expired. Please log in again.');
            setTimeout(showAuth, 2000);
        }
    } catch (err) {
        showNotification('Failed to refresh token');
    }
});

// Logout
logoutBtn.addEventListener('click', async () => {
    try {
        const res = await fetch('/auth/logout', {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${accessToken}` }
        });
        
        if (res.ok) {
            showNotification('Logged out successfully', 'success');
            showAuth();
        } else {
            showNotification('Logout failed');
        }
    } catch (err) {
        showNotification('Error during logout');
    }
});

// Logout All
logoutAllBtn.addEventListener('click', async () => {
    try {
        const res = await fetch('/auth/logout/all', {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${accessToken}` }
        });
        
        if (res.ok) {
            showNotification('All sessions revoked globally', 'success');
            showAuth();
        }
    } catch (err) {
        showNotification('Error during global logout');
    }
});
