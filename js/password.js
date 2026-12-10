(function () {
  'use strict';

  /* ---------- Password strength checker ---------- */
  var input = document.getElementById('pw-input');

  if (input) {
    var toggle = document.getElementById('pw-toggle');
    var bar = document.getElementById('strength-bar');
    var label = document.getElementById('strength-label');
    var tipsList = document.getElementById('pw-tips');

    var COMMON = [
      'password', 'passw0rd', '123456', '12345678', '123456789', '1234567890',
      'qwerty', 'qwertyuiop', 'abc123', 'letmein', 'welcome', 'admin',
      'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'master',
      'sunshine', 'princess', 'login', 'starwars', 'hello', 'freedom',
      'whatever', 'trustno1', 'shadow', 'superman', 'batman', 'secret'
    ];

    var KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];

    var LEVELS = [
      { max: 25, text: 'Very weak', cls: 'bar-1' },
      { max: 50, text: 'Weak',      cls: 'bar-2' },
      { max: 70, text: 'Fair',      cls: 'bar-3' },
      { max: 85, text: 'Strong',    cls: 'bar-4' },
      { max: 101, text: 'Very strong', cls: 'bar-5' }
    ];

    // Undo common letter-for-symbol swaps, e.g. "p@ssw0rd" -> "password"
    function normalise(str) {
      return str.toLowerCase()
        .replace(/[@4]/g, 'a')
        .replace(/3/g, 'e')
        .replace(/[1!|]/g, 'i')
        .replace(/0/g, 'o')
        .replace(/[5$]/g, 's')
        .replace(/7/g, 't');
    }

    function containsCommon(pw) {
      var lower = pw.toLowerCase();
      var norm = normalise(pw);
      for (var i = 0; i < COMMON.length; i++) {
        var w = COMMON[i];
        if (lower.indexOf(w) !== -1 || norm.indexOf(normalise(w)) !== -1) {
          return true;
        }
      }
      return false;
    }

    function hasSequence(pw) {
      var lower = pw.toLowerCase();
      var i, code;

      // Runs like abc, 123, cba, 321
      for (i = 0; i < lower.length - 2; i++) {
        code = lower.charCodeAt(i);
        var c2 = lower.charCodeAt(i + 1);
        var c3 = lower.charCodeAt(i + 2);
        if ((c2 - code === 1 && c3 - c2 === 1) || (code - c2 === 1 && c2 - c3 === 1)) {
          if (/[a-z0-9]/.test(lower.charAt(i))) { return true; }
        }
      }

      // Keyboard runs like qwe, asd, zxc
      for (var r = 0; r < KEYBOARD_ROWS.length; r++) {
        var row = KEYBOARD_ROWS[r];
        var reversed = row.split('').reverse().join('');
        for (i = 0; i < row.length - 2; i++) {
          var chunk = row.substr(i, 3);
          var rchunk = reversed.substr(i, 3);
          if (lower.indexOf(chunk) !== -1 || lower.indexOf(rchunk) !== -1) { return true; }
        }
      }
      return false;
    }

    function analyse(pw) {
      var tips = [];
      var types = {
        lower: /[a-z]/.test(pw),
        upper: /[A-Z]/.test(pw),
        digit: /[0-9]/.test(pw),
        symbol: /[^A-Za-z0-9]/.test(pw)
      };
      var variety = (types.lower ? 1 : 0) + (types.upper ? 1 : 0) +
                    (types.digit ? 1 : 0) + (types.symbol ? 1 : 0);

      // Length: up to 60 points. Variety: up to 40 points.
      var score = Math.min(pw.length, 20) * 3 + variety * 10;

      if (pw.length < 12) { tips.push('Use at least 12 characters. Longer is better; try a passphrase of 4 or more random words.'); }
      if (!types.upper || !types.lower) { tips.push('Mix uppercase and lowercase letters.'); }
      if (!types.digit) { tips.push('Add some numbers.'); }
      if (!types.symbol) { tips.push('Add a symbol such as ! ? # or %.'); }

      var repeats = /(.)\1{2,}/.test(pw);
      if (repeats) {
        score -= 20;
        tips.push('Avoid repeating the same character (like "aaa").');
      }

      if (hasSequence(pw)) {
        score -= 25;
        tips.push('Avoid sequences such as "abc", "123" or "qwerty".');
      }

      if (variety === 1) { score -= 10; }

      if (containsCommon(pw)) {
        score = Math.min(score, 15);
        tips.push('This contains a very common password or word. Attackers try these first.');
      }

      score = Math.max(0, Math.min(100, score));

      if (tips.length === 0) {
        tips.push('Great job. Use a unique password like this for every account, and store it in a password manager.');
      }

      return { score: score, tips: tips };
    }

    function render() {
      var pw = input.value;
      var li, i;

      if (!pw) {
        bar.className = 'strength-bar bar-0';
        label.textContent = 'Start typing to see your score.';
        tipsList.textContent = '';
        li = document.createElement('li');
        li.textContent = 'Use at least 12 characters. Longer is better.';
        tipsList.appendChild(li);
        return;
      }

      var result = analyse(pw);
      var level = LEVELS[LEVELS.length - 1];
      for (i = 0; i < LEVELS.length; i++) {
        if (result.score < LEVELS[i].max) { level = LEVELS[i]; break; }
      }

      bar.className = 'strength-bar ' + level.cls;
      label.textContent = 'Strength: ' + level.text + ' (' + result.score + '/100)';

      tipsList.textContent = '';
      for (i = 0; i < result.tips.length; i++) {
        li = document.createElement('li');
        li.textContent = result.tips[i];
        tipsList.appendChild(li);
      }
    }

    input.addEventListener('input', render);

    toggle.addEventListener('click', function () {
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      toggle.textContent = show ? 'Hide' : 'Show';
      toggle.setAttribute('aria-pressed', show ? 'true' : 'false');
    });
  }

  /* ---------- Phishing checklist ---------- */
  var form = document.getElementById('phish-form');

  if (form) {
    var flags = form.querySelectorAll('.flag');
    var result = document.getElementById('phish-result');

    var update = function () {
      var count = 0;
      for (var i = 0; i < flags.length; i++) {
        if (flags[i].checked) { count++; }
      }

      var cls, msg;
      if (count === 0) {
        cls = 'result-none';
        msg = 'Flags found: 0 of ' + flags.length + '. Tick the boxes above to assess the message.';
      } else if (count <= 2) {
        cls = 'result-low';
        msg = 'Flags found: ' + count + ' of ' + flags.length + '. Low to moderate risk. Stay cautious and verify the sender through a trusted channel.';
      } else if (count <= 5) {
        cls = 'result-medium';
        msg = 'Flags found: ' + count + ' of ' + flags.length + '. Suspicious. Do not click anything, and confirm with the organisation directly.';
      } else {
        cls = 'result-high';
        msg = 'Flags found: ' + count + ' of ' + flags.length + '. Very likely phishing. Do not respond. Report it and delete it.';
      }

      result.className = 'result ' + cls;
      result.textContent = msg;
    };

    form.addEventListener('change', update);
    form.addEventListener('reset', function () {
      // Reset fires before the boxes clear, so wait a tick
      window.setTimeout(update, 0);
    });
  }
})();
