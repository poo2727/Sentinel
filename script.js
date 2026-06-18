/**
 * Sentinel - Password Strength Intelligence Script
 * Client-Side security checks, score computation, and secure generation
 */

document.addEventListener('DOMContentLoaded', () => {
    // DOM Elements
    const passwordInput = document.getElementById('password-input');
    const togglePasswordBtn = document.getElementById('toggle-password-btn');
    const eyeIcon = togglePasswordBtn.querySelector('.eye-icon');
    const eyeOffIcon = togglePasswordBtn.querySelector('.eye-off-icon');
    const copyPasswordBtn = document.getElementById('copy-password-btn');
    
    const strengthLabel = document.getElementById('strength-label');
    const strengthScoreLabel = document.getElementById('strength-score-label');
    const progressBar = document.getElementById('progress-bar');
    
    // Checklist Elements
    const checks = {
        length: document.getElementById('check-length'),
        upper: document.getElementById('check-upper'),
        lower: document.getElementById('check-lower'),
        number: document.getElementById('check-number'),
        symbol: document.getElementById('check-symbol')
    };
    
    // Suggestions Elements
    const suggestionsSection = document.getElementById('suggestions-section');
    const suggestionsList = document.getElementById('suggestions-list');
    
    // Generator Elements
    const generatorToggle = document.getElementById('generator-toggle');
    const generatorPanel = document.getElementById('generator-panel');
    const lengthSlider = document.getElementById('length-slider');
    const lengthVal = document.getElementById('length-val');
    const genUpper = document.getElementById('gen-upper');
    const genLower = document.getElementById('gen-lower');
    const genNumbers = document.getElementById('gen-numbers');
    const genSymbols = document.getElementById('gen-symbols');
    const generateBtn = document.getElementById('generate-btn');
    
    // Toast Element
    const toast = document.getElementById('toast');

    // Setup Event Listeners
    passwordInput.addEventListener('input', evaluatePassword);
    togglePasswordBtn.addEventListener('click', togglePasswordVisibility);
    copyPasswordBtn.addEventListener('click', copyPasswordToClipboard);
    
    // Generator Accordion Toggle
    generatorToggle.addEventListener('click', () => {
        const isExpanded = generatorToggle.getAttribute('aria-expanded') === 'true';
        generatorToggle.setAttribute('aria-expanded', !isExpanded);
        generatorPanel.classList.toggle('expanded');
    });
    
    // Generator Length Slider Update
    lengthSlider.addEventListener('input', (e) => {
        lengthVal.textContent = e.target.value;
    });
    
    // Generate Password Trigger
    generateBtn.addEventListener('click', handlePasswordGeneration);

    /**
     * Toggles the input field visibility between password and text
     */
    function togglePasswordVisibility() {
        const isPassword = passwordInput.type === 'password';
        passwordInput.type = isPassword ? 'text' : 'password';
        
        if (isPassword) {
            eyeIcon.classList.add('hidden');
            eyeOffIcon.classList.remove('hidden');
            togglePasswordBtn.setAttribute('aria-label', 'Hide password');
        } else {
            eyeIcon.classList.remove('hidden');
            eyeOffIcon.classList.add('hidden');
            togglePasswordBtn.setAttribute('aria-label', 'Show password');
        }
    }

    /**
     * Copies the current password to the clipboard and shows a toast notification
     */
    function copyPasswordToClipboard() {
        const password = passwordInput.value;
        if (!password) {
            showToast('Please enter or generate a password first.');
            return;
        }

        navigator.clipboard.writeText(password)
            .then(() => {
                showToast('Password copied to clipboard!');
            })
            .catch(() => {
                showToast('Failed to copy password.');
            });
    }

    /**
     * Displays a temporary toast notification message
     */
    function showToast(message) {
        toast.textContent = message;
        toast.classList.add('show');
        toast.setAttribute('aria-hidden', 'false');
        
        setTimeout(() => {
            toast.classList.remove('show');
            toast.setAttribute('aria-hidden', 'true');
        }, 2500);
    }

    /**
     * Evaluates password strength and updates all related UI elements
     */
    function evaluatePassword() {
        const password = passwordInput.value;
        
        if (!password) {
            resetUI();
            return;
        }

        // 1. Run validation checks
        const evaluation = {
            length: password.length >= 8,
            upper: /[A-Z]/.test(password),
            lower: /[a-z]/.test(password),
            number: /[0-9]/.test(password),
            symbol: /[^A-Za-z0-9]/.test(password)
        };

        // 2. Update Checklist UI
        updateChecklistUI(evaluation);

        // 3. Compute score out of 100
        const score = calculateScore(password, evaluation);
        
        // 4. Update Strength Bar & Progress
        updateStrengthUI(score);

        // 5. Generate and Update Suggestions
        updateSuggestions(password, evaluation, score);
    }

    /**
     * Resets the visual state of the strength analyzer to initial values
     */
    function resetUI() {
        strengthLabel.textContent = 'Awaiting Input...';
        strengthLabel.style.color = 'var(--text-muted)';
        strengthScoreLabel.textContent = '0/100';
        progressBar.style.width = '0%';
        progressBar.style.backgroundColor = 'var(--strength-none)';
        
        // Reset checklist items to invalid/cross state
        Object.keys(checks).forEach(key => {
            checks[key].classList.remove('valid');
            checks[key].querySelector('.cross').classList.remove('hidden');
            checks[key].querySelector('.tick').classList.add('hidden');
        });

        // Hide suggestions section
        suggestionsSection.classList.add('hidden');
        suggestionsList.innerHTML = '';
    }

    /**
     * Updates the checks list (tick/cross display state)
     */
    function updateChecklistUI(evaluation) {
        Object.keys(checks).forEach(key => {
            const isValid = evaluation[key];
            const item = checks[key];
            const crossIcon = item.querySelector('.cross');
            const tickIcon = item.querySelector('.tick');

            if (isValid) {
                item.classList.add('valid');
                crossIcon.classList.add('hidden');
                tickIcon.classList.remove('hidden');
            } else {
                item.classList.remove('valid');
                crossIcon.classList.remove('hidden');
                tickIcon.classList.add('hidden');
            }
        });
    }

    /**
     * Calculates the complexity score of the password
     */
    function calculateScore(password, evaluation) {
        let score = 0;
        const len = password.length;

        // A. Length Score (Max 40 points)
        if (len >= 16) score += 40;
        else if (len >= 12) score += 35;
        else if (len >= 8) score += 25;
        else if (len >= 6) score += 15;
        else score += 5;

        // B. Character Variety (Max 40 points)
        if (evaluation.lower) score += 10;
        if (evaluation.upper) score += 10;
        if (evaluation.number) score += 10;
        if (evaluation.symbol) score += 10;

        // C. Advanced Variety Bonuses (Max 20 points)
        if (len > 0) {
            // Check ratio of unique characters to discourage simple repetitions like 'aaaaaaa'
            const uniqueChars = new Set(password).size;
            const uniqueRatio = uniqueChars / len;
            if (uniqueRatio >= 0.7) score += 10;
            else if (uniqueRatio >= 0.4) score += 5;

            // Penalty avoidance: no sequential repeated characters (e.g. 'aa', '11')
            const hasRepeats = /(.)\1/.test(password);
            if (!hasRepeats) score += 5;

            // Full house bonus: meets all basic criteria and has length >= 12
            if (len >= 12 && evaluation.lower && evaluation.upper && evaluation.number && evaluation.symbol) {
                score += 5;
            }
        }

        // Security Cap rules
        if (len < 6) return Math.min(score, 15);  // Critical weakness
        if (len < 8) return Math.min(score, 35);  // Insufficient length for medium/strong

        return Math.min(score, 100);
    }

    /**
     * Updates the strength rating label and animated bar colors
     */
    function updateStrengthUI(score) {
        strengthScoreLabel.textContent = `${score}/100`;
        progressBar.style.width = `${score}%`;

        if (score < 40) {
            strengthLabel.textContent = 'Weak ❌';
            strengthLabel.style.color = 'var(--strength-weak)';
            progressBar.style.backgroundColor = 'var(--strength-weak)';
        } else if (score < 75) {
            strengthLabel.textContent = 'Medium ⚠️';
            strengthLabel.style.color = 'var(--strength-medium)';
            progressBar.style.backgroundColor = 'var(--strength-medium)';
        } else {
            strengthLabel.textContent = 'Strong ✅';
            strengthLabel.style.color = 'var(--strength-strong)';
            progressBar.style.backgroundColor = 'var(--strength-strong)';
        }
    }

    /**
     * Compiles custom dynamic suggestions based on score and checks
     */
    function updateSuggestions(password, evaluation, score) {
        suggestionsList.innerHTML = '';
        
        if (score >= 90) {
            const perfectionNotice = document.createElement('div');
            perfectionNotice.className = 'suggestion-item';
            perfectionNotice.style.color = 'var(--strength-strong)';
            perfectionNotice.style.fontWeight = '500';
            perfectionNotice.textContent = 'Excellent password! It meets elite complexity requirements.';
            suggestionsList.appendChild(perfectionNotice);
            suggestionsSection.classList.remove('hidden');
            return;
        }

        const items = [];

        // Length suggestion
        if (password.length < 12) {
            items.push('Make the password longer. 12 to 16 characters significantly improves security against cracking.');
        }

        // Missing character pools suggestions
        if (!evaluation.upper) {
            items.push('Include uppercase characters (A-Z) to mix symbol states.');
        }
        if (!evaluation.lower) {
            items.push('Add lowercase characters (a-z) for standard dictionary variation.');
        }
        if (!evaluation.number) {
            items.push('Introduce numeric values (0-9).');
        }
        if (!evaluation.symbol) {
            items.push('Incorporate symbols or punctuation rules (e.g. @, #, $, %).');
        }

        // Repetitive keys check
        const uniqueRatio = new Set(password).size / password.length;
        if (uniqueRatio < 0.5) {
            items.push('Reduce repeating characters. Use more unique values.');
        }

        // Add suggestions to lists
        if (items.length > 0) {
            items.forEach(text => {
                const li = document.createElement('div');
                li.className = 'suggestion-item';
                li.textContent = text;
                suggestionsList.appendChild(li);
            });
            suggestionsSection.classList.remove('hidden');
        } else {
            suggestionsSection.classList.add('hidden');
        }
    }

    /**
     * Handles password generation request from the UI inputs
     */
    function handlePasswordGeneration() {
        const length = parseInt(lengthSlider.value, 10);
        
        // Character sets
        const charPools = {
            upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
            lower: 'abcdefghijklmnopqrstuvwxyz',
            numbers: '0123456789',
            symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?'
        };

        let activePool = '';
        const guaranteedCharacters = [];

        // Check toggles
        if (genUpper.checked) {
            activePool += charPools.upper;
            guaranteedCharacters.push(getRandomCharFromString(charPools.upper));
        }
        if (genLower.checked) {
            activePool += charPools.lower;
            guaranteedCharacters.push(getRandomCharFromString(charPools.lower));
        }
        if (genNumbers.checked) {
            activePool += charPools.numbers;
            guaranteedCharacters.push(getRandomCharFromString(charPools.numbers));
        }
        if (genSymbols.checked) {
            activePool += charPools.symbols;
            guaranteedCharacters.push(getRandomCharFromString(charPools.symbols));
        }

        // Fallback in case no option was checked
        if (!activePool) {
            genLower.checked = true;
            activePool += charPools.lower;
            guaranteedCharacters.push(getRandomCharFromString(charPools.lower));
            showToast('Checked lowercase automatically to generate.');
        }

        let generatedPassword = '';
        const fillLength = length - guaranteedCharacters.length;

        // Generate random remaining parts using secure crypto values
        const randomBuffer = new Uint32Array(fillLength);
        window.crypto.getRandomValues(randomBuffer);

        for (let i = 0; i < fillLength; i++) {
            const index = randomBuffer[i] % activePool.length;
            generatedPassword += activePool[index];
        }

        // Inject guaranteed characters to ensure criteria are checked
        generatedPassword += guaranteedCharacters.join('');

        // Shuffle the final string to prevent predictable patterns
        generatedPassword = shuffleString(generatedPassword);

        // Put generated password to input, trigger assessment & show type
        passwordInput.value = generatedPassword;
        evaluatePassword();
        
        // Automatically reveal password so user can see what was generated
        if (passwordInput.type === 'password') {
            togglePasswordVisibility();
        }

        showToast('Password generated and filled!');
    }

    /**
     * Returns a random character from a given string using window.crypto
     */
    function getRandomCharFromString(str) {
        const buffer = new Uint32Array(1);
        window.crypto.getRandomValues(buffer);
        return str[buffer[0] % str.length];
    }

    /**
     * Fisher-Yates shuffle implementation utilizing cryptographically secure values
     */
    function shuffleString(str) {
        const arr = str.split('');
        const len = arr.length;
        const buffer = new Uint32Array(len);
        window.crypto.getRandomValues(buffer);

        for (let i = len - 1; i > 0; i--) {
            const j = buffer[i] % (i + 1);
            const temp = arr[i];
            arr[i] = arr[j];
            arr[j] = temp;
        }
        return arr.join('');
    }
});
