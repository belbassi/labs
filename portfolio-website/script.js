// Hacker Portfolio JavaScript

document.addEventListener('DOMContentLoaded', function() {
    // Initialize Matrix Background
    initMatrixBackground();

    // Update Date/Time
    updateDateTime();
    setInterval(updateDateTime, 1000);

    // Handle Form Submission
    handleSecureCommForm();

    // Add typing effect to logo
    initTypingEffect();

    // Add scanline effect
    initScanlineEffect();

    // Add console effects
    initConsoleEffects();
});

function initMatrixBackground() {
    const matrixBackground = document.getElementById('matrix-background');
    if (!matrixBackground) return;

    const chars = "0123456789ABCDEFghijklnpqrtuxyz";
    const fontSize = 14;
    const columns = Math.floor(window.innerWidth / fontSize);

    const drops = [];
    for (let i = 0; i < columns; i++) {
        drops[i] = 1;
    }

    function draw() {
        // Clear with semi-transparent black
        const ctx = matrixBackground.getContext('2d') ||
                   (function() {
                       const canvas = document.createElement('canvas');
                       canvas.width = window.innerWidth;
                       canvas.height = window.innerHeight;
                       matrixBackground.appendChild(canvas);
                       return canvas.getContext('2d');
                   })();

        ctx.fillStyle = 'rgba(0, 0, 0, 0.05)';
        ctx.fillRect(0, 0, matrixBackground.width, matrixBackground.height);

        ctx.fillStyle = '#0f0'; // Green text
        ctx.font = fontSize + 'px monospace';

        for (let i = 0; i < drops.length; i++) {
            const text = chars.charAt(Math.floor(Math.random() * chars.length));
            ctx.fillText(text, i * fontSize, drops[i] * fontSize);

            if (drops[i] * fontSize > window.innerHeight && Math.random() > 0.975) {
                drops[i] = 0;
            }
            drops[i]++;
        }
    }

    // Initialize canvas
    const canvas = document.createElement('canvas');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    matrixBackground.appendChild(canvas);

    // Animation loop
    setInterval(draw, 50);

    // Handle resize
    window.addEventListener('resize', () => {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
    });
}

function updateDateTime() {
    const dateTimeElement = document.getElementById('date-time');
    if (!dateTimeElement) return;

    const now = new Date();
    const options = {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    };
    dateTimeElement.textContent = now.toLocaleString('en-US', options);
}

function handleSecureCommForm() {
    const form = document.getElementById('secureCommForm');
    const statusDiv = document.getElementById('transmissionStatus');

    if (!form) return;

    form.addEventListener('submit', function(e) {
        e.preventDefault();

        const handle = document.getElementById('handle').value.trim();
        const frequency = document.getElementById('frequency').value.trim();
        const message = document.getElementById('message').value.trim();
        const encryption = document.getElementById('encryption').value;

        // Simple validation
        if (!handle || !frequency || !message) {
            showTransmissionStatus('ERROR: MISSING FIELDS DETECTED', 'error');
            return;
        }

        // Validate email format
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(frequency)) {
            showTransmissionStatus('ERROR: INVALID FREQUENCY FORMAT', 'error');
            return;
        }

        // Simulate transmission delay
        showTransmissionStatus('TRANSMITTING PAYLOAD...', 'transmitting');

        setTimeout(() => {
            // Simulate successful transmission
            showTransmissionStatus('PAYLOAD DELIVERED SUCCESSFULLY', 'success');

            // Clear form
            form.reset();

            // Hide status after 3 seconds
            setTimeout(() => {
                statusDiv.style.display = 'none';
            }, 3000);
        }, 1500);
    });
}

function showTransmissionStatus(message, type) {
    const statusDiv = document.getElementById('transmissionStatus');
    if (!statusDiv) return;

    statusDiv.textContent = message;
    statusDiv.className = type;
    statusDiv.style.display = 'block';

    // Add blinking effect for errors
    if (type === 'error') {
        statusDiv.style.animation = 'blinkRed 1s infinite';
    } else if (type === 'success') {
        statusDiv.style.animation = 'blinkGreen 1s infinite';
    } else {
        statusDiv.style.animation = 'none';
    }
}

function initTypingEffect() {
    const typedText = document.getElementById('typed-text');
    if (!typedText) return;

    const text = "0xMohammed";
    let index = 0;

    function type() {
        if (index < text.length) {
            typedText.textContent = text.substring(0, index + 1);
            index++;
            setTimeout(type, 150);
        } else {
            // Keep blinking cursor
            const blink = document.querySelector('.blink');
            if (blink) {
                blink.style.animation = 'blinkCursor 1s infinite';
            }
        }
    }

    type();
}

function initScanlineEffect() {
    // Create scanline overlay
    const scanline = document.createElement('div');
    scanline.style.position = 'fixed';
    scanline.style.top = '0';
    scanline.style.left = '0';
    scanline.style.width = '100%';
    scanline.style.height = '100%';
    scanline.style.backgroundImage =
        'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0, 255, 65, 0.05) 2px, rgba(0, 255, 65, 0.05) 4px)';
    scanline.style.pointerEvents = 'none';
    scanline.style.zIndex = '9999';
    scanline.style.opacity = '0.3';
    document.body.appendChild(scanline);
}

function initConsoleEffects() {
    // Add occasional console-like messages
    const consoleMessages = [
        "[SYSTEM] Firewall logs cleared",
        "[NETWORK] Suspicious packet detected from 185.199.108.153",
        "[SECURITY] Intrusion attempt blocked",
        "[UPDATE] Virus definitions updated",
        "[ALERT] Port scan detected on eth0",
        "[INFO] SSH connection from 10.0.0.5 established",
        "[WARNING] Failed login attempt for root",
        "[SYSTEM] Memory dump initiated",
        "[NETWORK] DNS tunneling detected",
        "[SECURITY] Privilege escalation attempt blocked"
    ];

    // Occasionally add a message to the terminal (commented out to avoid spam)
    // setInterval(() => {
    //     if (Math.random() > 0.95) { // 5% chance
    //         const msg = consoleMessages[Math.floor(Math.random() * consoleMessages.length)];
    //         // Could add to terminal output here
    //     }
    // }, 5000);
}