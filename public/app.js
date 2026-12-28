(() => {
  const screens = {
    brief: document.getElementById("screen-brief"),
    active: document.getElementById("screen-active"),
    busted: document.getElementById("screen-busted"),
    escaped: document.getElementById("screen-escaped"),
  };

  const wantedBadge = document.getElementById("wanted-badge");
  const phaseLabel = document.getElementById("phase-label");
  const roundCounter = document.getElementById("round-counter");
  const roundTimeText = document.getElementById("round-time-text");
  const totalTimeText = document.getElementById("total-time-text");
  const roundBar = document.getElementById("round-bar");
  const totalBar = document.getElementById("total-bar");
  const promptBox = document.getElementById("prompt-box");
  const answerForm = document.getElementById("answer-form");
  const answerInput = document.getElementById("answer-input");
  const btnSubmit = document.getElementById("btn-submit");
  const btnStart = document.getElementById("btn-start");
  const btnRetry = document.getElementById("btn-retry");
  const btnPlayAgain = document.getElementById("btn-play-again");
  const bustedTitle = document.getElementById("busted-title");
  const escapedTitle = document.getElementById("escaped-title");
  const flagBox = document.getElementById("flag-box");

  let sessionToken = null;
  let timerId = null;
  let roundDuration = 5.0;
  let totalDuration = 60.0;
  let roundEndsAt = 0;
  let totalEndsAt = 0;
  let busy = false;

  function showScreen(name) {
    Object.entries(screens).forEach(([key, el]) => {
      el.classList.toggle("hidden", key !== name);
    });
    wantedBadge.classList.toggle("hidden", name !== "active");
  }

  function stopTimers() {
    if (timerId !== null) {
      clearInterval(timerId);
      timerId = null;
    }
  }

  function updateBars() {
    const now = performance.now();
    const rLeft = Math.max(0, (roundEndsAt - now) / 1000);
    const tLeft = Math.max(0, (totalEndsAt - now) / 1000);

    roundTimeText.textContent = `${rLeft.toFixed(1)}s`;
    totalTimeText.textContent = `${tLeft.toFixed(1)}s`;

    const rPct = Math.max(0, Math.min(100, (rLeft / roundDuration) * 100));
    const tPct = Math.max(0, Math.min(100, (tLeft / totalDuration) * 100));
    roundBar.style.width = `${rPct}%`;
    totalBar.style.width = `${tPct}%`;
    roundBar.classList.toggle("danger", rPct < 30);
    totalBar.classList.toggle("danger", tPct < 20);

    if (sessionToken && (rLeft <= 0 || tLeft <= 0)) {
      showBusted("Busted.");
    }
  }

  function applyRound(data) {
    sessionToken = data.session;
    roundDuration = data.round_timeout || 5.0;
    totalDuration = data.total_timeout || 60.0;

    const now = performance.now();
    roundEndsAt = now + roundDuration * 1000;
    const totalLeft = typeof data.total_remaining === "number" ? data.total_remaining : totalDuration;
    totalEndsAt = now + totalLeft * 1000;

    wantedBadge.textContent = data.wanted;
    phaseLabel.textContent = data.phase;
    roundCounter.textContent = `Round ${data.round} / ${data.total_rounds}`;
    promptBox.textContent = data.prompt;

    answerInput.value = "";
    showScreen("active");
    updateBars();

    stopTimers();
    timerId = setInterval(updateBars, 80);

    requestAnimationFrame(() => answerInput.focus());
  }

  function showBusted(msg) {
    stopTimers();
    sessionToken = null;
    bustedTitle.textContent = msg || "Busted.";
    showScreen("busted");
  }

  function showEscaped(data) {
    stopTimers();
    sessionToken = null;
    escapedTitle.textContent = data.message || "Clean getaway. Here's your cut:";
    flagBox.textContent = data.flag || "";
    showScreen("escaped");
  }

  async function startHeist() {
    if (busy) return;
    busy = true;
    btnStart.disabled = true;
    btnRetry.disabled = true;
    try {
      const res = await fetch("/api/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const data = await res.json();
      if (!res.ok || data.status !== "active") {
        showBusted(data.message);
        return;
      }
      applyRound(data);
    } catch (_err) {
      showBusted("Busted.");
    } finally {
      busy = false;
      btnStart.disabled = false;
      btnRetry.disabled = false;
    }
  }

  async function submitAnswer(ev) {
    ev.preventDefault();
    if (busy || !sessionToken) return;
    busy = true;
    btnSubmit.disabled = true;
    try {
      const res = await fetch("/api/answer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session: sessionToken,
          answer: answerInput.value,
        }),
      });
      const data = await res.json();
      if (data.status === "escaped") {
        showEscaped(data);
        return;
      }
      if (!res.ok || data.status !== "active") {
        showBusted(data.message);
        return;
      }
      applyRound(data);
    } catch (_err) {
      showBusted("Busted.");
    } finally {
      busy = false;
      btnSubmit.disabled = false;
    }
  }

  btnStart.addEventListener("click", startHeist);
  btnRetry.addEventListener("click", startHeist);
  btnPlayAgain.addEventListener("click", startHeist);
  answerForm.addEventListener("submit", submitAnswer);
})();
