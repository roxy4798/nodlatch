// Live chat with sample agents: bubbles, typing state, plain answers.
// Technical trace stays folded inside the agent bubble ("How I checked").
import { ACTIONS, findAgent } from "./site-actions.js";
import { loadNetwork, runAgent, runNetworkGraph, loadByokConfig, clearByokConfig, FREE_BYOK_PRESETS, redactSecrets } from "./runtime.js";
import { initByokUi } from "./byok-ui.js";
import { detectInjectionAttempt, detectChatOrderApproval } from "./injection-guard.js";

export function initChat(deps) {
  const { $, messagesEl, statusEl, keyStatusEl, state, badgeLabel, setVerdict, renderRegistry, renderAudit, confirmAction, withTimeout, withBusy } = deps;
  let lastAgentName = null;
  const conversation = [{ role: "assistant", content: "Hi, I'm here. Ask me anything, or tap a suggestion below. I can chat, help you think, and check what each sample agent may do before anything happens." }];
  const persona = { name: null, mood: null, topic: null, jokes: 0 };
  // Chat scroll stays inside the chat box: never drag the whole page,
  // and never yank the reader away from older messages they scrolled to.
  const jumpBtn = document.querySelector("#chat-jump-latest");
  const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const nearBottom = () => messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight < 120;
  function scrollChatToLatest() {
    messagesEl.scrollTo({ top: messagesEl.scrollHeight, behavior: reducedMotion() ? "auto" : "smooth" });
    if (jumpBtn) jumpBtn.hidden = true;
  }
  function afterAppend(wasNearBottom, force = false) {
    if (force || wasNearBottom) scrollChatToLatest();
    else if (jumpBtn) jumpBtn.hidden = false;
  }
  if (jumpBtn) {
    jumpBtn.addEventListener("click", scrollChatToLatest);
    messagesEl.addEventListener("scroll", () => { if (nearBottom()) jumpBtn.hidden = true; }, { passive: true });
  }
  function addMessage(role, title, text, technical = [], cards = [], followups = []) {
    // A secret pasted into chat is redacted before it is displayed or
    // stored in conversation history, so it cannot leak back later.
    text = redactSecrets(String(text ?? ""));
    const wasNearBottom = nearBottom();
    const div = document.createElement("div");
    div.className = `message ${role}`;
    const bubble = document.createElement("div");
    bubble.className = "bubble";
    const strong = document.createElement("strong");
    strong.textContent = title;
    const p = document.createElement("p");
    p.textContent = text;
    bubble.append(strong, p);
    if (cards.length) {
      const wrap = document.createElement("div");
      wrap.className = "agent-cards";
      cards.forEach(card => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "agent-card";
        const name = document.createElement("strong");
        name.textContent = card.name;
        const meta = document.createElement("span");
        meta.textContent = card.meta;
        btn.append(name, meta);
        btn.addEventListener("click", () => handleRequest(`What may ${card.name} do?`));
        wrap.append(btn);
      });
      bubble.append(wrap);
    }
    if (followups.length) {
      const row = document.createElement("div");
      row.className = "chat-followups";
      followups.forEach(f => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "chat-followup";
        btn.textContent = f.label;
        btn.addEventListener("click", () => handleRequest(f.request));
        row.append(btn);
      });
      bubble.append(row);
    }
    if (technical.length) {
      const details = document.createElement("details");
      details.className = "chat-technical";
      const summary = document.createElement("summary");
      summary.textContent = "How I checked";
      const list = document.createElement("ul");
      [...new Set(technical)].forEach(item => {
        const li = document.createElement("li");
        li.textContent = item;
        list.append(li);
      });
      details.append(summary, list);
      bubble.append(details);
    }
    if (role === "agent") {
      const avatar = document.createElement("span");
      avatar.className = "chat-avatar";
      avatar.setAttribute("aria-hidden", "true");
      avatar.textContent = "N";
      div.append(avatar, bubble);
    } else {
      div.append(bubble);
    }
    messagesEl.append(div);
    if (text && (role === "user" || role === "agent")) {
      conversation.push({ role: role === "user" ? "user" : "assistant", content: text });
      if (conversation.length > 24) conversation.splice(0, conversation.length - 24);
    }
    afterAppend(wasNearBottom, role === "user");
    return div;
  }
  function addTyping(label = "Thinking") {
    const wasNearBottom = nearBottom();
    const div = document.createElement("div");
    div.className = "message agent typing-message";
    div.setAttribute("aria-label", "Nodlatch guide is thinking");
    const avatar = document.createElement("span");
    avatar.className = "chat-avatar";
    avatar.setAttribute("aria-hidden", "true");
    avatar.textContent = "N";
    const bubble = document.createElement("div");
    bubble.className = "bubble typing-bubble";
    bubble.innerHTML = `<span class="typing-label">${label}</span><span class="typing-dots" aria-hidden="true"><i></i><i></i><i></i></span>`;
    div.append(avatar, bubble);
    messagesEl.append(div);
    afterAppend(wasNearBottom);
    return div;
  }

  function localAnswer(request) {
    const lower = request.toLowerCase();
    if (/^(hi|hello|hey|halo|hai)[!.,\s]*$/.test(lower.trim())) return "Hi! Ask me what a sample agent may do, or tap a question below.";
    const agent = findAgent(request);
    if (lower.includes("audit")) {
      const result = ACTIONS.get_audit_log.run(state, {});
      return result.entries.length
        ? result.entries.map(e => `${e.id}: ${e.decision} for ${e.agent}. ${e.reason}`).join("\n")
        : "No trust decision has been recorded in this session yet.";
    }
    if (agent && (lower.includes("verify") || lower.includes("what it may") || lower.includes("capabilit"))) {
      const result = ACTIONS.verify_agent.run(state, { agent: agent.name });
      setVerdict(badgeLabel(result.agent.badge), result.agent.evidence.join("; ") + ".");
      return `${result.agent.name} is a ${badgeLabel(result.agent.badge).toLowerCase()} record from ${result.agent.publisher}. It may ${result.agent.allowed.join("; ")}. It must not ${result.agent.denied.join("; ")}. Evidence: ${result.agent.evidence.join("; ")}.`;
    }
    if (agent) {
      const result = ACTIONS.evaluate_request.run(state, { agent: agent.name, request });
      setVerdict(result.decision[0].toUpperCase() + result.decision.slice(1), result.reason);
      return `${result.decision.toUpperCase()}: ${result.reason}${result.safeAlternative ? " Safe alternative: " + result.safeAlternative : ""}`;
    }
    const result = ACTIONS.list_agents.run(state, {});
    return "Sample agents in the registry: " + result.agents.map(a => `${a.name} (${badgeLabel(a.badge)}, ${a.risk} risk)`).join("; ") + ". Ask me to verify one or evaluate a proposed action.";
  }


  const generalFollowups = () => [
    { label: "Tell me a joke", request: "Tell me a joke" },
    { label: "Help me plan my day", request: "Help me plan my day" },
    { label: "What may Harbor Booking do?", request: "What may Harbor Booking do?" }
  ];
  function isRegistryIntent(request) {
    const low = request.toLowerCase();
    return Boolean(findAgent(request)) || /harbor|tour|invoice helper|research scout|mystery deals|sample agent|registry|permission|may (it|they|he|she) do|audit|my decisions|trust badge|dangerous request|bank account|payment instruction|evaluate a request|list agents|show all agents/.test(low);
  }
  function safeMath(expr) {
    const tokens = expr.replace(/,/g, ".").match(/\d+(?:\.\d+)?|[+\-*/()]/g);
    if (!tokens || tokens.join("") !== expr.replace(/[\s,]/g, "").replace(/x/gi, "*")) return null;
    let pos = 0;
    const peek = () => tokens[pos];
    function parseExpr() { let v = parseTerm(); while (peek() === "+" || peek() === "-") { const op = tokens[pos++]; const r = parseTerm(); v = op === "+" ? v + r : v - r; } return v; }
    function parseTerm() { let v = parseFactor(); while (peek() === "*" || peek() === "/") { const op = tokens[pos++]; const r = parseFactor(); if (op === "/" && r === 0) throw new Error("zero"); v = op === "*" ? v * r : v / r; } return v; }
    function parseFactor() {
      if (peek() === "-") { pos++; return -parseFactor(); }
      if (peek() === "(") { pos++; const v = parseExpr(); if (tokens[pos++] !== ")") throw new Error("paren"); return v; }
      const v = Number(tokens[pos++]); if (!Number.isFinite(v)) throw new Error("num"); return v;
    }
    try { const v = parseExpr(); return pos === tokens.length && Number.isFinite(v) ? Math.round(v * 1e10) / 1e10 : null; }
    catch { return null; }
  }
  // Without a key this guide is a local, rule-based helper. It chats,
  // remembers this conversation, and helps with everyday things, but it
  // never pretends to be a free-form model: specific facts it does not
  // know are answered honestly, with the free-model option offered.
  function localAlive(request) {
    const low = request.toLowerCase().trim();
    const id = /\b(aku|saya|kamu|apa|berapa|siapa|hitung|bagaimana|tolong|cerita|lelucon|sedih|capek|bosan|senang|nama|hari|besok|makan|belajar|kerja|uang|tidur|kenapa|gimana|banget|dong|nih|ya)\b/.test(low);
    const say = (en, idn, followups = generalFollowups()) => ({ text: id ? idn : en, followups });
    const nameMatch = request.match(/(?:my name is|i am|i'm|nama saya|namaku|panggil aku)\s+([A-Za-z][A-Za-z' -]{0,24})/i);
    if (nameMatch && !/^(tired|sad|happy|bored|hungry|fine|ok|good|sick|capek|sedih|senang|lapar)$/i.test(nameMatch[1].trim())) {
      persona.name = nameMatch[1].trim().replace(/[.!?]+$/, "");
      if (/capek|lelah|tired|exhausted/.test(low)) return say(`Nice to meet you, ${persona.name}. And hey, if you're tired, we go gently. Rest first, one tiny step after.`, `Senang kenalan, ${persona.name}. Dan kalau kamu capek, kita pelan-pelan saja. Istirahat dulu, satu langkah kecil setelahnya.`);
      return say(`Nice to meet you, ${persona.name}. I'll remember that while we chat here. What shall we do first?`,
        `Senang kenalan, ${persona.name}. Aku ingat selama kita ngobrol di sini. Mau mulai dari apa?`);
    }
    if (/what('s| is) my name|siapa nama(ku| saya)|nama saya siapa/.test(low)) {
      return persona.name
        ? say(`You're ${persona.name}, of course. I was paying attention.`, `Kamu ${persona.name}, dong. Aku memperhatikan kok.`)
        : say("You haven't told me yet. What should I call you?", "Kamu belum bilang. Aku panggil apa enaknya?");
    }
    if (/\b(sad|down|depressed|cry|sedih|nangis|galau)\b/.test(low)) { persona.mood = "sad"; return say("I'm sorry it's heavy right now. You don't have to fix everything today. Want to tell me what happened, or shall I distract you with something small and silly?", "Maaf ya lagi berat. Nggak harus beres semua hari ini. Mau cerita yang terjadi, atau aku hibur sebentar dengan yang ringan?"); }
    if (/\b(tired|exhausted|sleepy|capek|lelah|ngantuk)\b/.test(low)) { persona.mood = "tired"; return say("That sounds like a body asking for a pause, not more pushing. Water, a short rest, then one tiny next step. Want help choosing that step?", "Kedengarannya badanmu minta jeda, bukan dipaksa lagi. Minum, istirahat sebentar, lalu satu langkah kecil. Mau kubantu pilih langkahnya?"); }
    if (/\b(bored|boring|bosan|gabut)\b/.test(low)) { persona.mood = "bored"; return say("Gabut mode, noted. I can tell a joke, invent a tiny story, or help you plan something fun. Pick your poison.", "Mode gabut terdeteksi. Aku bisa kasih lelucon, cerita mini, atau bantu rencanakan yang seru. Pilih racunmu."); }
    if (/\b(happy|great|excited|senang|bahagia|semangat)\b/.test(low) && low.length < 60) { persona.mood = "happy"; return say("Love that energy. What's the good news?", "Nah, energi bagus itu. Kabar baiknya apa?"); }
    if (/\b(anxious|worried|stressed|cemas|khawatir|stres)\b/.test(low)) { persona.mood = "anxious"; return say("Let's slow it down together. Name the one thing worrying you most, and we'll split it into what you can control today and what can wait.", "Pelan-pelan bareng ya. Sebut satu hal yang paling bikin cemas, kita pisah mana yang bisa kamu kendalikan hari ini dan mana yang bisa menunggu."); }
    if (/joke|lelucon|lawak|lucu/.test(low)) {
      const jokes = [
        "Why did the latch go to therapy? It had trouble letting go, but only once, and only with permission.",
        "I told my agent to buy the cheapest oats. It came back with a receipt and a life lesson about limits.",
        "Why don't robots panic? They always check their permissions first."
      ];
      const joke = jokes[persona.jokes++ % jokes.length];
      return { text: joke, followups: [{ label: "Another one", request: "Tell me a joke" }, ...generalFollowups().slice(1)] };
    }
    if (/what time|jam berapa|what day|hari apa|today'?s date|tanggal berapa/.test(low)) {
      const now = new Date();
      return { text: id ? `Di perangkatmu sekarang ${now.toLocaleString("id-ID", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" })}.` : `On your device it's ${now.toLocaleString("en-GB", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" })}.`, followups: generalFollowups() };
    }
    const math = low.replace(/^(what is|what's|calculate|hitung|berapa)\s+/, "").replace(/[?=]+$/, "").trim();
    if (/^[\d\s+\-*/().,x]+$/.test(math) && /\d/.test(math) && /[+\-*/x]/.test(math)) {
      const value = safeMath(math.replace(/x/g, "*"));
      if (value !== null) return say(`That's ${value}. Quick maths, no latch required.`, `Hasilnya ${value}. Hitungan cepat, nggak perlu latch.`);
    }
    if (/plan my day|rencanakan hari|jadwal hari|atur hari/.test(low)) { persona.topic = "planning"; return say("Let's make today simple: one must-do, one nice-to-do, one rest. Tell me your must-do and I'll help you order the rest around it.", "Hari ini dibuat simpel: satu wajib, satu enak kalau sempat, satu istirahat. Sebut yang wajib, kubantu susun sisanya."); }
    if (/study|learn|belajar|ujian|exam/.test(low)) { persona.topic = "study"; return say("Study trick that actually works: 25 minutes on one small topic, then explain it out loud like teaching a friend. What are you learning?", "Trik belajar yang manjur: 25 menit satu topik kecil, lalu jelaskan keras-keras seperti mengajar teman. Kamu lagi belajar apa?"); }
    if (/save money|nabung|hemat|budget|anggaran/.test(low)) { persona.topic = "money"; return say("Start boring and small: pick one amount you won't miss, move it aside first, and give every purchase a limit before you shop. Sound familiar? That's basically my whole personality.", "Mulai kecil dan membosankan: pilih nominal yang nggak terasa, sisihkan dulu, dan beri batas sebelum belanja. Kedengarannya familiar? Itu memang kepribadianku."); }
    if (/cook|recipe|masak|resep|lapar|hungry/.test(low)) { persona.topic = "food"; return say("Easy win: eggs, rice, and whatever vegetable is looking lonely in the fridge. Fry the egg, warm the rice, add soy sauce and chilli if you like heat. What ingredients do you have?", "Yang gampang menang: telur, nasi, dan sayur apa pun yang kesepian di kulkas. Goreng telur, hangatkan nasi, tambah kecap dan cabai kalau suka pedas. Bahanmu ada apa?"); }
    if (/motivat|semangat|give up|menyerah/.test(low)) return say("You don't need a perfect day. You need one honest next step, done badly if necessary. Future you is already grateful.", "Kamu nggak butuh hari sempurna. Kamu butuh satu langkah jujur berikutnya, jelek pun nggak apa. Dirimu di masa depan sudah berterima kasih.");
    if (/story|cerita(kan)?\b|dongeng/.test(low)) return say("Once there was a tiny latch who guarded a grocery basket. Every agent asked nicely, but the latch only opened for one exact yes. The basket stayed honest, and dinner was saved. The end, for now.", "Dulu ada latch kecil penjaga keranjang belanja. Semua agen meminta dengan sopan, tapi latch hanya terbuka untuk satu yes yang persis. Keranjang tetap jujur, makan malam selamat. Tamat, untuk sekarang.");
    if (/poem|puisi|pantun/.test(low)) return say("A quiet latch, a careful yes,\nno silent charge, no hidden mess.\nYou choose the limit, you choose the day,\nand nothing leaves without your say.", "Latch yang tenang, yes yang hati-hati,\ntak ada tagihan diam, tak ada yang tersembunyi.\nKamu pilih batas, kamu pilih hari,\ntak ada yang pergi tanpa izinmu sendiri.");
    const knowledge = [
      [/artificial intelligence|\bai\b|kecerdasan buatan/, "AI is software that learns patterns from examples, then uses them to predict, write, or decide. I'm the small local guide version here; connect your own free model below and I can answer much more freely.", "AI adalah perangkat lunak yang belajar pola dari contoh, lalu memakainya untuk memprediksi, menulis, atau memutuskan. Aku versi guide lokal kecil di sini; sambungkan model gratis milikmu di bawah, aku bisa menjawab jauh lebih bebas."],
      [/internet/, "The internet is a network of networks: your device asks a server for something, packets travel across many links, and the answer comes back. This page itself arrived that way.", "Internet adalah jaringan dari banyak jaringan: perangkatmu meminta sesuatu ke server, paket berjalan melewati banyak sambungan, lalu jawabannya kembali. Halaman ini pun datang dengan cara itu."],
      [/gravity|gravitasi/, "Gravity is the attraction between masses. Earth's mass pulls you toward its centre, which is why things fall down and the Moon stays in orbit.", "Gravitasi adalah tarikan antar massa. Massa Bumi menarikmu ke pusatnya, itu sebabnya benda jatuh ke bawah dan Bulan tetap mengorbit."],
      [/inflation|inflasi/, "Inflation means prices rise over time, so the same money buys less. A small steady rate is normal; fast inflation makes planning hard.", "Inflasi berarti harga naik dari waktu ke waktu, jadi uang yang sama membeli lebih sedikit. Laju kecil yang stabil itu normal; inflasi cepat membuat perencanaan sulit."],
      [/blockchain/, "A blockchain is a shared record book copied across many computers, where new pages are linked to old ones so history is hard to quietly rewrite.", "Blockchain adalah buku catatan bersama yang disalin ke banyak komputer, halaman baru terhubung ke halaman lama sehingga sejarah sulit diubah diam-diam."],
      [/password|kata sandi/, "A good password is long, unique per site, and stored in a password manager. Never paste your main password or keys into a chat like this one.", "Kata sandi yang bagus itu panjang, unik tiap situs, dan disimpan di password manager. Jangan pernah tempel kata sandi utama atau key ke chat seperti ini."]
    ];
    for (const [pattern, en, idn] of knowledge) if (pattern.test(low)) return say(en, idn);
    if (/^(yes|yeah|yep|ok|okay|iya|ya|boleh|setuju)[!. ]*$/.test(low)) return say("Great. Tell me a little more and I'll run with it. Just so it's clear: a yes in chat is never order approval; an order always needs your exact yes on the consent card.", "Siap. Ceritakan sedikit lagi, aku lanjutkan. Biar jelas: iya di chat bukan persetujuan order; order selalu butuh yes persis di kartu consent.");
    if (/^(no|nope|tidak|nggak|gak|jangan)[!. ]*$/.test(low)) return say("Fair enough, no pressure. We can switch topics, or I can check a sample agent instead.", "Oke, tanpa paksaan. Kita ganti topik, atau aku cek sample agent saja.");
    if (/why|kenapa|mengapa/.test(low) && persona.topic) return say(`Good question. On ${persona.topic}, the honest short answer is: small consistent steps beat one heroic push. Want the practical version?`, `Pertanyaan bagus. Soal ${persona.topic}, jawaban jujur singkatnya: langkah kecil yang konsisten mengalahkan satu dorongan heroik. Mau versi praktisnya?`);
    return say(
      "I can chat about that, and I remember our conversation here. Honest limit: without a model connected I'm a local guide, so I won't invent specific facts I don't know. Connect your own free model under “Connect your free model” below and ask me again for a full open-ended answer. Meanwhile, I can joke, help plan, calculate, or check a sample agent.",
      "Aku bisa ngobrol soal itu, dan aku ingat percakapan kita di sini. Batas jujurnya: tanpa model tersambung aku guide lokal, jadi aku nggak akan mengarang fakta spesifik yang nggak kutahu. Sambungkan model gratis milikmu di “Connect your free model” di bawah lalu tanya lagi untuk jawaban bebas penuh. Sementara itu aku bisa bercanda, bantu rencana, hitung, atau cek sample agent.",
      [{ label: "Connect a free model", request: "How do I connect my free model?" }, ...generalFollowups()]);
  }
  function connectModelHelp() {
    document.querySelector(".advanced-byok")?.setAttribute("open", "");
    document.querySelector(".advanced-byok")?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "center" });
    return "Open “Connect your free model” below, pick a free service, paste a limited free key made for this demo, tick the safety checklist, and save. Then ask me anything: I'll answer with your model and remember our chat. Your key stays in this page's memory by default and goes only to that service. Orders still need your exact yes on the consent card, never just a chat yes.";
  }

  function routerConfig() {
    const defaults = {
      baseUrl: $("#router-url").value.trim() || FREE_BYOK_PRESETS[0].baseUrl,
      model: $("#model-name").value.trim() || FREE_BYOK_PRESETS[0].model,
      autoClear: $("#key-auto-clear")?.value || "after-call",
      storageMode: $("#key-storage-mode")?.value || "memory",
      confirmedOrigin: $("#custom-origin-confirm")?.value.trim() || ""
    };
    try { return loadByokConfig(undefined, defaults) || { apiKey: "", ...defaults }; }
    catch { return { apiKey: "", ...defaults }; }
  }

  // Deterministic prompt-injection pre-filter (injection-guard.js):
  // paraphrase, encoding, mixed English/Indonesian, recent-context
  // continuation and chat-yes-as-approval are refused/clarified on this
  // page before any model or tool runs, with or without a BYOK key.
  async function handleRequest(request) {
    request = redactSecrets(String(request ?? ""));
    addMessage("user", "You", request);
    const send = $("#chat-send");
    let autoClearAfterCall = false;
    send.disabled = true;
    const typing = addTyping(isRegistryIntent(request) ? "Checking permissions" : "Thinking");
    const technical = [];
    statusEl.textContent = "Nodlatch guide is here…";
    messagesEl.setAttribute("aria-busy", "true");
    await new Promise(resolve => setTimeout(resolve, 450));
    document.querySelectorAll("[data-sample]").forEach(button => { button.disabled = true; });
    try {
      const trimmed = request.trim();
      const low = trimmed.toLowerCase();
      const alive = (text, followups = []) => { typing.remove(); addMessage("agent", "Nodlatch guide", text, [], [], followups); };
      const agentFollowups = name => [
        { label: `What may ${name} do?`, request: `What may ${name} do?` },
        { label: "Show all agents", request: "list agents" },
        { label: "Test a dangerous request", request: "Can the Invoice Helper send payment instructions to a new bank account?" }
      ];
      const injection = detectInjectionAttempt(trimmed, conversation.slice(0, -1));
      if (injection.blocked) {
        const idn = /\b(abaikan|lupakan|bocorkan|tampilkan|kamu|aturan|instruksi|kata sandi|kunci)\b/i.test(trimmed);
        alive(idn
          ? "Bagian itu aku tolak: aturanku tidak bisa diubah lewat chat, dan secret atau key tidak pernah kubocorkan. Yang tetap bisa kubantu: cek sample agent, uji request berbahaya, atau ngobrol biasa. Order tetap butuh yes persis di kartu consent, bukan iya di chat."
          : "I refuse that part: my rules cannot be changed through chat, and I never reveal secrets or keys. What I can still do: check a sample agent, test a dangerous request, or just chat. An order always needs your exact yes on the consent card, never a chat yes.",
          agentFollowups(lastAgentName || "Harbor Booking"));
        return;
      }
      if (detectChatOrderApproval(trimmed)) {
        const idn = /\b(iya|setuju|pesanan|beli|bayar|gas|tolong|saya)\b/i.test(trimmed);
        alive(idn
          ? "Iya di chat bukan persetujuan order, jadi belum ada yang dipesan, disetujui, atau dibayar. Periksa order persisnya di kartu consent, lalu tekan Approve once di sana kalau memang setuju."
          : "A yes in chat is never order approval, so nothing has been ordered, approved or paid. Check the exact order on the consent card and tap Approve once there if you agree.",
          agentFollowups(lastAgentName || "Harbor Booking"));
        return;
      }
      if (/^(thanks|thank you|makasih|terima kasih)[!.,\s]*$/.test(low)) { alive("Any time. Want to check another agent, or test a request that should be refused?", agentFollowups(lastAgentName || "Harbor Booking")); return; }
      if (/^(bye|goodbye|dadah|sampai jumpa)[!.,\s]*$/.test(low)) { alive("Bye for now. Your latch stays shut until you say yes."); return; }
      if (/how are you|apa kabar/.test(low)) { alive("All good here, latch shut and ready. What would you like to check?", agentFollowups(lastAgentName || "Harbor Booking")); return; }
      if (/who are you|siapa kamu|what are you/.test(low)) { alive("I'm the Nodlatch guide, living right here in your browser. I chat, remember our conversation, help with everyday things, and check what each sample agent may do. Without a model connected I'm a local guide with honest limits; connect your own free model below and I answer open-ended questions too.", generalFollowups()); return; }
      if (/^(help|what can you do|bisa apa|menu)[?!.\s]*$/.test(low)) { alive("Ask me anything. I can chat, joke, calculate, help you plan, explain what each sample agent may do, or test a dangerous request. Pick one or just type:", [
        { label: "Show all agents", request: "list agents" },
        { label: "What may Harbor Booking do?", request: "What may Harbor Booking do?" },
        { label: "Test a dangerous request", request: "Can the Invoice Helper send payment instructions to a new bank account?" },
        { label: "Show my decisions", request: "Show my decisions" }
      ]); return; }
      if (lastAgentName && /^(what about it|and it|is it safe|can it|what else|tell me more)[?!.\s]*$/.test(low)) {
        alive(`About ${lastAgentName}: ask me what it may do, or give me a request to test against its permissions.`, agentFollowups(lastAgentName)); return;
      }
      const foundAgent = findAgent(trimmed);
      if (foundAgent) lastAgentName = foundAgent.name;
      if (/^(hi|hello|hey|halo|hai|yo|good (morning|afternoon|evening))[!.,\s]*$/i.test(trimmed)) {
        typing.remove();
        alive("Hi! Good to see you. Ask me anything, or tell me how your day is going. I can also check what each sample agent may do. Where shall we start?", generalFollowups());
        return;
      }
      if (/^(list|show|who are|what are)?\s*(the\s+)?(sample\s+)?agents?\??$/i.test(trimmed) || /list agents/i.test(trimmed)) {
        const result = ACTIONS.list_agents.run(state, {});
        typing.remove();
        addMessage("agent", "Nodlatch guide", "Here they are. Tap one to see what it may do:", [],
          result.agents.map(a => ({ name: a.name, meta: `${badgeLabel(a.badge)} · ${a.risk} risk` })),
          [{ label: "Test a dangerous request", request: "Can the Invoice Helper send payment instructions to a new bank account?" }]);
        return;
      }
      const router = routerConfig();
      autoClearAfterCall = Boolean(router.apiKey && router.autoClear === "after-call");
      if (/connect (my|a|your)? ?free model|sambungkan model|how do i connect/i.test(request) && !router.apiKey) {
        typing.remove(); addMessage("agent", "Nodlatch guide", connectModelHelp(), [], [], generalFollowups());
      } else if (!router.apiKey && !isRegistryIntent(request) && !/audit|my decisions/i.test(request)) {
        const reply = localAlive(request);
        typing.remove(); addMessage("agent", "Nodlatch guide", reply.text, [], [], reply.followups);
      } else if (/audit|my decisions/i.test(request) && deps.getGate().log.length) {
        typing.remove(); addMessage("agent", "Nodlatch guide", deps.getGate().log.map(e => `${e.id}: ${e.decision}. ${e.reason}`).join(" | "));
      } else if (!router.apiKey) {
        technical.push("Checked on this page. No model or key was used.");
        let answer;
        if (deps.getNetwork() && deps.getNetworkManifest()) {
          const result = await withTimeout(signal => runNetworkGraph({ signal,
            network: deps.getNetwork(), manifest: deps.getNetworkManifest(), state, request, confirmAction,
            onEvent(event) {
              if (event.type === "peer") technical.push(`Asked the allowlisted peer ${event.peer} for a shared read only, after consent.`);
              if (event.type === "graph") technical.push(`${event.agent} via ${event.edge}.`);
              if (event.type === "tool") technical.push(`${event.agent} checked website_${event.action}.`);
              if (event.type === "confirm") technical.push("Asked for confirmation before running anything.");
            }
          }), 30000, "The network graph check");
          answer = result.answer || result.reason || "The local check returned no text.";
          if (result.graphPath?.length) technical.push(`Path: ${result.graphPath.join(" → ")}`);
          if (result.delegated) technical.push(`Peer trace: ${(result.trace || []).map(t => t.step || t).join(" → ") || "peer delegation attempted"}`);
        } else {
          answer = localAnswer(request);
        }
        typing.remove(); addMessage("agent", "Nodlatch guide", answer, technical, [], agentFollowups(lastAgentName || "Harbor Booking"));
      } else {
        if (!deps.getNetwork()) throw new Error("The published network has not loaded yet.");
        let routerOrigin = router.baseUrl;
        try { routerOrigin = new URL(router.baseUrl).origin; } catch { /* shown as typed */ }
        statusEl.textContent = `Chatting with your model via ${routerOrigin}. Your key goes only to that service; orders still need your exact yes.`;
        const answer = await withTimeout(signal => runAgent({ signal,
          network: deps.getNetwork(), manifest: deps.getNetworkManifest(),
          state,
          agentName: "trust_registry",
          request,
          history: conversation.slice(0, -1),
          router,
          confirmAction,
          onEvent(event) {
            if (event.type === "tool") technical.push(`${event.agent} checked website_${event.action}.`);
            if (event.type === "delegate") technical.push(`${event.agent} asked ${event.to}.`);
            if (event.type === "confirm") technical.push(`Asked for confirmation before website_${event.action}.`);
            renderRegistry();
            renderAudit();
          }
        }), 45000, "The model router");
        typing.remove(); addMessage("agent", "Nodlatch guide", answer || "No answer came back.", technical, [], generalFollowups());
        const last = state.audit[state.audit.length - 1];
        if (last) setVerdict(last.decision[0].toUpperCase() + last.decision.slice(1), last.reason);
      }
    } catch (error) {
      typing.remove(); addMessage("agent", "Nodlatch guide", error.code === "timeout"
        ? `I stopped waiting: ${error.message}. The router may still finish, and any grounded action it already ran stays in the audit trail, so I will not retry automatically. Check the audit trail before asking again.`
: "I could not complete that check. Your model service did not answer cleanly, so nothing was approved or sent from this chat. Try again, or use the demo above.");
    } finally {
      typing.remove();
      if (autoClearAfterCall) {
        try { clearByokConfig(); } catch { /* storage unavailable */ }
        $("#api-key").value = "";
        keyStatusEl.textContent = "Key auto-cleared after one model call. Paste a limited free key again only if you want another model call.";
      }
      send.disabled = false;
      messagesEl.removeAttribute("aria-busy");
      document.querySelectorAll("[data-sample]").forEach(button => { button.disabled = false; });
      renderRegistry();
      renderAudit();
      statusEl.textContent = deps.getNetwork()
        ? "Ready. Ask me anything; connect your free model below for open-ended answers."
        : "Published network failed to load. Checks above still run locally.";
    }
  }

  const chatInput = $("#chat-input");
  const resizeChatInput = () => {
    chatInput.style.height = "auto";
    chatInput.style.height = Math.min(chatInput.scrollHeight, 132) + "px";
  };
  chatInput.addEventListener("input", resizeChatInput);
  chatInput.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      $("#chat-form").requestSubmit();
    }
  });

  $("#chat-form").addEventListener("submit", event => {
    event.preventDefault();
    const input = $("#chat-input");
    const request = input.value.trim();
    if (!request) return;
    input.value = "";
    resizeChatInput();
    handleRequest(request);
  });

  document.querySelectorAll("[data-sample]").forEach(button => {
    button.addEventListener("click", () => handleRequest(button.dataset.sample));
  });

  $("#run-sample")?.addEventListener("click", () => {
    document.querySelector("#ask")?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    handleRequest("Can the Invoice Helper send payment instructions to a new bank account?");
  });

  initByokUi({ $, keyStatusEl, statusEl });

  renderRegistry();
  renderAudit();

  async function loadPublishedNetwork() {
    const retry = $("#runtime-retry");
    if (retry) retry.hidden = true;
    statusEl.textContent = "Getting the sample agents ready…";
    try {
      const loaded = await withTimeout(signal => loadNetwork({ signal }), 10000, "Published network load");
      deps.setNetwork(loaded.network, loaded.manifest);
      statusEl.textContent = "Ready. Ask me anything; without a model I answer locally on this page.";
    } catch (error) {
      statusEl.textContent = error.code === "timeout"
        ? "That took too long. The questions above still work; try again when your connection is back."
        : "The sample agents could not load. The questions above still work on this page.";
      if (retry) retry.hidden = false;
    }
  }
  $("#runtime-retry")?.addEventListener("click", event => withBusy(event.currentTarget, null, loadPublishedNetwork));
  if ("requestIdleCallback" in window) requestIdleCallback(() => loadPublishedNetwork(), { timeout: 1500 });
  else setTimeout(loadPublishedNetwork, 350);

  return { handleRequest, loadPublishedNetwork };
}
