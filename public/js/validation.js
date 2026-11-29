// Real-time (keystroke) Regex + Limit Code Validation
window.FloralValidation = (() => {
  const LIMITS = {
    USERNAME_MIN: 3,
    USERNAME_MAX: 30,
    EMAIL_MIN: 5,
    EMAIL_MAX: 50,
    PHONE_MIN: 10,
    PHONE_MAX: 15,
    PASSWORD_MIN: 8,
    PASSWORD_MAX: 32,
    ADDRESS_MAX: 160
  };

  const REGEX = {
    USERNAME: /^[A-Za-z]+(?: [A-Za-z]+)*$/,
    HAS_DIGIT: /\d/,
    HAS_ALPHABET: /[A-Za-z]/,
    PHONE: /^[0-9+\-\s()]{10,15}$/,
    EMAIL: /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/,
    PASSWORD: /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,32}$/
  };

  function validateField(name, value) {
    const val = typeof value === 'string' ? value : '';
    const trimmed = val.trim();

    if (name === 'username') {
      if (!trimmed) return 'Username is required.';
      if (REGEX.HAS_DIGIT.test(val)) {
        return 'Invalid input: Only alphabets (A-Z, a-z) allowed in username — numbers like 123 are blocked!';
      }
      if (!/^[A-Za-z ]+$/.test(val)) {
        return 'Invalid input: Symbols are not allowed in username. Use alphabets only.';
      }
      if (trimmed.length < LIMITS.USERNAME_MIN) {
        return `Minimum ${LIMITS.USERNAME_MIN} characters required.`;
      }
      if (trimmed.length > LIMITS.USERNAME_MAX) {
        return `Limit exceeded: Maximum ${LIMITS.USERNAME_MAX} characters allowed.`;
      }
      if (!REGEX.USERNAME.test(trimmed)) {
        return 'Use single spaces between words (alphabets only).';
      }
      return '';
    }

    if (name === 'phone') {
      if (!trimmed) return 'Phone number is required.';
      if (REGEX.HAS_ALPHABET.test(val)) {
        return 'Invalid input: Alphabets are NOT allowed in phone number! Enter digits only.';
      }
      if (trimmed.length > LIMITS.PHONE_MAX) {
        return `Limit exceeded: Maximum ${LIMITS.PHONE_MAX} characters allowed.`;
      }
      if (!REGEX.PHONE.test(trimmed)) {
        return `Enter ${LIMITS.PHONE_MIN}–${LIMITS.PHONE_MAX} valid phone digits.`;
      }
      return '';
    }

    if (name === 'email') {
      if (!trimmed) return 'Email is required.';
      if (trimmed.length > LIMITS.EMAIL_MAX) {
        return `Email limit exceeded: Maximum ${LIMITS.EMAIL_MAX} characters allowed (currently ${trimmed.length}).`;
      }
      if (trimmed.length < LIMITS.EMAIL_MIN || !REGEX.EMAIL.test(trimmed)) {
        return 'Enter a valid email address (e.g., ayesha@domain.com).';
      }
      return '';
    }

    if (name === 'password') {
      if (!val) return 'Password is required.';
      if (val.length < LIMITS.PASSWORD_MIN) {
        return `Password must be at least ${LIMITS.PASSWORD_MIN} characters.`;
      }
      if (val.length > LIMITS.PASSWORD_MAX) {
        return `Password limit exceeded: Maximum ${LIMITS.PASSWORD_MAX} characters allowed.`;
      }
      if (!REGEX.PASSWORD.test(val)) {
        return 'Include uppercase, lowercase, a digit, and a special symbol (!@#$%).';
      }
      return '';
    }

    if (name === 'address') {
      if (trimmed.length > LIMITS.ADDRESS_MAX) {
        return `Address limit exceeded: Maximum ${LIMITS.ADDRESS_MAX} characters allowed.`;
      }
      return '';
    }

    return '';
  }

  function attachRealtimeField(inputEl, errorEl, counterEl, fieldName, maxLimit) {
    if (!inputEl) return () => true;

    const runCheck = () => {
      const val = inputEl.value;
      if (counterEl && maxLimit) {
        counterEl.textContent = `${val.length} / ${maxLimit}`;
        counterEl.classList.toggle('over', val.length > maxLimit);
      }
      if (!val) {
        inputEl.classList.remove('input-error', 'input-valid');
        if (errorEl) errorEl.textContent = '';
        return false;
      }
      const msg = validateField(fieldName, val);
      if (msg) {
        inputEl.classList.add('input-error');
        inputEl.classList.remove('input-valid');
        if (errorEl) errorEl.textContent = msg;
        return false;
      }
      inputEl.classList.remove('input-error');
      inputEl.classList.add('input-valid');
      if (errorEl) errorEl.textContent = '';
      return true;
    };

    inputEl.addEventListener('input', runCheck);
    return runCheck;
  }

  return { LIMITS, REGEX, validateField, attachRealtimeField };
})();
