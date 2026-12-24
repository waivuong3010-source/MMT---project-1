/* OGK Dashboard Interactive Helpers — Tabler-Style UI (Thành viên 3) */
(function () {
  "use strict";

  // 0. Light / Dark Theme Toggle (shadcn-admin style, CSP-safe)
  function initThemeToggle() {
    const saved = window.localStorage ? localStorage.getItem("ogk_theme") : null;
    if (saved === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    }
    const btn = document.getElementById("ogk-theme-toggle");
    if (!btn) return;
    const syncLabel = () => {
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      btn.textContent = isDark ? "☀ Sáng" : "☾ Tối";
    };
    syncLabel();
    btn.addEventListener("click", () => {
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      const next = isDark ? "light" : "dark";
      if (next === "dark") {
        document.documentElement.setAttribute("data-theme", "dark");
      } else {
        document.documentElement.removeAttribute("data-theme");
      }
      if (window.localStorage) localStorage.setItem("ogk_theme", next);
      syncLabel();
    });
  }

  // 1. Mobile Sidebar Drawer Toggle
  function initSidebarDrawer() {
    const sidebar = document.getElementById("ogk-sidebar");
    const overlay = document.getElementById("ogk-sidebar-overlay");
    const toggleBtn = document.getElementById("ogk-menu-toggle");
    if (!sidebar || !overlay || !toggleBtn) return;

    const close = () => {
      sidebar.classList.remove("open");
      overlay.classList.remove("open");
    };
    toggleBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
      overlay.classList.toggle("open");
    });
    overlay.addEventListener("click", close);
  }

  // 2. Lịch tuần 7x48 kiểu Google Calendar / Notion Calendar (Cách 5 — kéo chọn từng ô 30 phút)
  function initScheduleMatrix() {
    const container = document.getElementById("schedule-matrix-root");
    const hiddenInput = document.getElementById("schedule_matrix_7x48");
    const counterEl = document.getElementById("schedule-hours-summary");
    if (!container || !hiddenInput) return;

    let matrix;
    try {
      matrix = JSON.parse(hiddenInput.value);
      if (!Array.isArray(matrix) || matrix.length !== 7) throw new Error("Invalid");
    } catch (_) {
      matrix = Array.from({ length: 7 }, () => Array(48).fill(0));
    }

    const days = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];
    const fullDays = ["Chủ nhật", "Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7"];
    const SLOT_PX = 22;
    let dragging = false;
    let dragDay = -1;
    let paintValue = 1;
    let initialScrolled = false;
    let weekOffset = 0; // 0 = tuần hiện tại, -1 = tuần trước, +1 = tuần sau
    const todayDow = new Date().getDay();
    let selectedMobileDay = todayDow === 0 ? 6 : todayDow - 1; // 0=T2..6=CN
    let forceFullWeekOnMobile = false;
    let mobileDragPaint = false;

    const childInput = document.querySelector('input[name="child_id"]');
    const notesStorageKey = `ogk_schedule_notes_${childInput ? childInput.value : "default"}`;
    let blockNotes = {};
    try {
      blockNotes = JSON.parse((window.localStorage && localStorage.getItem(notesStorageKey)) || "{}");
    } catch (_) {
      blockNotes = {};
    }

    function saveNotes() {
      if (window.localStorage) {
        localStorage.setItem(notesStorageKey, JSON.stringify(blockNotes));
      }
    }

    function resolveBlockNote(dayIdx, blk) {
      const exactKey = `${dayIdx}_${blk.start}_${blk.end}`;
      if (blockNotes[exactKey]) {
        return blockNotes[exactKey];
      }
      // Bảo toàn ghi chú nếu người dùng vừa kéo mở rộng / thu gọn khối giờ cùng ngày
      const prefix = `${dayIdx}_`;
      let migratedKey = null;
      for (const k of Object.keys(blockNotes)) {
        if (!k.startsWith(prefix)) continue;
        const parts = k.split("_");
        if (parts.length !== 3) continue;
        const oldStart = parseInt(parts[1], 10);
        const oldEnd = parseInt(parts[2], 10);
        if (Number.isNaN(oldStart) || Number.isNaN(oldEnd)) continue;
        if (oldStart < blk.end && oldEnd > blk.start) {
          migratedKey = k;
          break;
        }
      }
      if (migratedKey) {
        const val = blockNotes[migratedKey];
        blockNotes[exactKey] = val;
        delete blockNotes[migratedKey];
        saveNotes();
        return val;
      }
      return "";
    }

    function pad2(n) {
      return String(n).padStart(2, "0");
    }

    function formatDM(d) {
      return `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)}`;
    }

    function formatDMY(d) {
      return `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)}/${d.getFullYear()}`;
    }

    function getMondayOfWeek(offsetWeeks) {
      const now = new Date();
      const dayOfWeek = now.getDay(); // 0=CN, 1=T2...
      const diffToMonday = dayOfWeek === 0 ? -6 : 1 - dayOfWeek;
      const mon = new Date(now.getFullYear(), now.getMonth(), now.getDate() + diffToMonday + offsetWeeks * 7);
      return mon;
    }

    function isSameDate(a, b) {
      return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
    }

    function openNoteModal(dayIdx, blk, dateObj, currentNote) {
      const existing = document.getElementById("ogk-note-modal");
      if (existing) existing.remove();

      const backdrop = document.createElement("div");
      backdrop.id = "ogk-note-modal";
      backdrop.className = "ogk-modal-backdrop";

      const box = document.createElement("div");
      box.className = "ogk-modal-box";

      const title = document.createElement("h4");
      title.textContent = `Ghi chú khung giờ ${days[dayIdx]} (${formatDM(dateObj)})`;
      box.appendChild(title);

      const sub = document.createElement("div");
      sub.className = "muted";
      sub.style.marginBottom = "0.75rem";
      sub.textContent = `Khung ${slotToTime(blk.start)} – ${slotToTime(blk.end)} • Nhập ghi chú hiển thị trên ô lịch:`;
      box.appendChild(sub);

      const input = document.createElement("input");
      input.type = "text";
      input.maxLength = 60;
      input.placeholder = "Ví dụ: Học Toán OLM, Luyện tiếng Anh, Giải trí...";
      input.value = currentNote || "";
      box.appendChild(input);

      const actions = document.createElement("div");
      actions.className = "btn-row";
      actions.style.justifyContent = "flex-end";
      actions.style.marginTop = "0.85rem";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn btn-outline btn-sm";
      cancelBtn.textContent = "Hủy";
      cancelBtn.addEventListener("click", () => backdrop.remove());

      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.className = "btn btn-primary btn-sm";
      saveBtn.textContent = "Lưu ghi chú";
      const commit = () => {
        const key = `${dayIdx}_${blk.start}_${blk.end}`;
        const val = input.value.trim();
        if (val) {
          blockNotes[key] = val;
        } else {
          delete blockNotes[key];
        }
        saveNotes();
        backdrop.remove();
        render();
      };
      saveBtn.addEventListener("click", commit);
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          commit();
        } else if (e.key === "Escape") {
          backdrop.remove();
        }
      });

      actions.appendChild(cancelBtn);
      actions.appendChild(saveBtn);
      box.appendChild(actions);
      backdrop.appendChild(box);
      backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) backdrop.remove();
      });
      document.body.appendChild(backdrop);
      input.focus();
      input.select();
    }

    function slotToTime(slot) {
      const hh = String(Math.floor(slot / 2)).padStart(2, "0");
      const mm = slot % 2 === 0 ? "00" : "30";
      return `${hh}:${mm}`;
    }

    function syncInput() {
      hiddenInput.value = JSON.stringify(matrix);
      if (counterEl) {
        let totalSlots = 0;
        for (let d = 0; d < 7; d++) {
          for (let s = 0; s < 48; s++) totalSlots += matrix[d][s] ? 1 : 0;
        }
        counterEl.textContent = `Tổng khung cho phép: ${(totalSlots / 2).toFixed(1)} giờ / tuần • Kéo trên cột ngày để thêm/xóa khung 30 phút`;
      }
    }

    function extractBlocks(dayRow) {
      const blocks = [];
      let start = -1;
      for (let s = 0; s <= 48; s++) {
        const val = s < 48 ? dayRow[s] : 0;
        if (val && start === -1) {
          start = s;
        } else if (!val && start !== -1) {
          blocks.push({ start, end: s });
          start = -1;
        }
      }
      return blocks;
    }

    function render() {
      const existingBody = container.querySelector(".gcal-scroll-body");
      const prevScrollTop = existingBody ? existingBody.scrollTop : 0;
      const now = new Date();
      const monday = getMondayOfWeek(weekOffset);
      const sunday = new Date(monday.getFullYear(), monday.getMonth(), monday.getDate() + 6);
      const weekDates = Array.from({ length: 7 }, (_, i) =>
        new Date(monday.getFullYear(), monday.getMonth(), monday.getDate() + i)
      );

      // Thanh ngày tháng năm hiện tại + nút chuyển Tuần trước / Hôm nay / Tuần sau
      const toolbar = document.createElement("div");
      toolbar.className = "gcal-toolbar";

      const dateInfo = document.createElement("div");
      dateInfo.className = "gcal-date-info";
      const todayPill = document.createElement("span");
      todayPill.className = "gcal-today-pill";
      todayPill.textContent = `Hôm nay: ${fullDays[now.getDay()]}, ${formatDMY(now)}`;
      const rangeSpan = document.createElement("span");
      rangeSpan.textContent = `Tuần ${formatDMY(monday)} – ${formatDMY(sunday)}`;
      dateInfo.appendChild(todayPill);
      dateInfo.appendChild(rangeSpan);

      const navGroup = document.createElement("div");
      navGroup.className = "gcal-nav-group";

      const prevBtn = document.createElement("button");
      prevBtn.type = "button";
      prevBtn.className = "btn btn-outline btn-sm";
      prevBtn.textContent = "← Tuần trước";
      prevBtn.addEventListener("click", () => { weekOffset -= 1; render(); });

      const todayBtn = document.createElement("button");
      todayBtn.type = "button";
      todayBtn.className = "btn btn-outline btn-sm";
      todayBtn.textContent = "Tuần này";
      todayBtn.addEventListener("click", () => { weekOffset = 0; render(); });

      const nextBtn = document.createElement("button");
      nextBtn.type = "button";
      nextBtn.className = "btn btn-outline btn-sm";
      nextBtn.textContent = "Tuần sau →";
      nextBtn.addEventListener("click", () => { weekOffset += 1; render(); });

      navGroup.appendChild(prevBtn);
      navGroup.appendChild(todayBtn);
      navGroup.appendChild(nextBtn);

      const isMobileNarrow = window.innerWidth <= 720;
      const singleDayMode = isMobileNarrow && !forceFullWeekOnMobile;

      if (isMobileNarrow) {
        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "btn btn-outline btn-sm";
        viewBtn.textContent = singleDayMode ? "7 ngày" : "1 ngày";
        viewBtn.addEventListener("click", () => {
          forceFullWeekOnMobile = !forceFullWeekOnMobile;
          render();
        });
        navGroup.appendChild(viewBtn);

        if (singleDayMode) {
          const paintModeBtn = document.createElement("button");
          paintModeBtn.type = "button";
          paintModeBtn.className = "btn btn-sm " + (mobileDragPaint ? "btn-primary" : "btn-outline");
          paintModeBtn.textContent = mobileDragPaint ? "Kéo vẽ: Bật" : "Cuộn / Chạm";
          paintModeBtn.title = "Bật để kéo vẽ nhiều ô trên cảm ứng; tắt để cuộn dọc thoải mái và chạm từng ô";
          paintModeBtn.addEventListener("click", () => {
            mobileDragPaint = !mobileDragPaint;
            render();
          });
          navGroup.appendChild(paintModeBtn);
        }
      }

      toolbar.appendChild(dateInfo);
      toolbar.appendChild(navGroup);

      // Thanh chọn ngày T2..CN cho điện thoại (khi ở chế độ 1 ngày)
      const mobileDaysBar = document.createElement("div");
      mobileDaysBar.className = "gcal-mobile-days";
      if (!singleDayMode) {
        mobileDaysBar.style.display = "none";
      } else {
        for (let d = 0; d < 7; d++) {
          const dBtn = document.createElement("button");
          dBtn.type = "button";
          dBtn.className = "gcal-mobile-day-btn" + (d === selectedMobileDay ? " active" : "");
          dBtn.innerHTML = `${days[d]}<small>${formatDM(weekDates[d])}</small>`;
          dBtn.addEventListener("click", () => {
            selectedMobileDay = d;
            render();
          });
          mobileDaysBar.appendChild(dBtn);
        }
      }

      const visibleDays = singleDayMode ? [selectedMobileDay] : [0, 1, 2, 3, 4, 5, 6];

      const grid = document.createElement("div");
      grid.className =
        "gcal-grid" +
        (singleDayMode ? " single-day" : "") +
        (singleDayMode && mobileDragPaint ? " drag-paint-mode" : "");

      const corner = document.createElement("div");
      corner.className = "gcal-head";
      corner.textContent = "Giờ";
      grid.appendChild(corner);

      for (const d of visibleDays) {
        const slotsOn = matrix[d].reduce((acc, v) => acc + (v ? 1 : 0), 0);
        const head = document.createElement("div");
        const isToday = isSameDate(weekDates[d], now);
        head.className = "gcal-head" + (isToday ? " is-today" : "");
        head.innerHTML = `${days[d]}<span class="gcal-day-date">${formatDM(weekDates[d])}</span><small>${(slotsOn / 2).toFixed(1)}h</small>`;
        grid.appendChild(head);
      }

      const timeCol = document.createElement("div");
      timeCol.className = "gcal-time-col";
      for (let h = 0; h < 24; h++) {
        const lbl = document.createElement("div");
        lbl.className = "gcal-hour-label";
        lbl.textContent = `${String(h).padStart(2, "0")}:00`;
        timeCol.appendChild(lbl);
      }
      grid.appendChild(timeCol);

      for (const d of visibleDays) {
        const col = document.createElement("div");
        const isToday = isSameDate(weekDates[d], now);
        col.className = "gcal-day-col" + (isToday ? " is-today" : "");
        col.dataset.day = String(d);

        // 48 hit-targets (30 phút/ô) — hỗ trợ chuột, cảm ứng (Pointer Events) và bàn phím
        for (let s = 0; s < 48; s++) {
          const hit = document.createElement("div");
          const slotLabel = `${days[d]} (${formatDM(weekDates[d])}) ${slotToTime(s)} – ${slotToTime(s + 1)}`;
          hit.className = "gcal-slot-hit";
          hit.dataset.day = String(d);
          hit.dataset.slot = String(s);
          hit.tabIndex = 0;
          hit.setAttribute("role", "switch");
          hit.setAttribute("aria-checked", matrix[d][s] ? "true" : "false");
          hit.setAttribute("aria-label", `${slotLabel}: ${matrix[d][s] ? "Cho phép" : "Khóa"}`);
          hit.title = slotLabel;

          let handledByPointer = false;
          hit.addEventListener("pointerdown", (e) => {
            if (e.button !== undefined && e.button !== 0) return;
            if (e.pointerType === "touch" && singleDayMode && !mobileDragPaint) {
              // Cho phép cuộn dọc tự nhiên trên màn hình điện thoại; chạm nhanh sẽ đổi trạng thái ở sự kiện click
              handledByPointer = false;
              return;
            }
            handledByPointer = true;
            e.preventDefault();
            dragging = true;
            dragDay = d;
            paintValue = matrix[d][s] ? 0 : 1;
            matrix[d][s] = paintValue;
            try {
              container.setPointerCapture(e.pointerId);
            } catch (_) {
              /* ignore if synthetic event */
            }
            render();
          });
          hit.addEventListener("click", () => {
            if (handledByPointer) {
              handledByPointer = false;
              return;
            }
            matrix[d][s] = matrix[d][s] ? 0 : 1;
            render();
          });
          hit.addEventListener("keydown", (e) => {
            if (e.key === " " || e.key === "Enter") {
              e.preventDefault();
              matrix[d][s] = matrix[d][s] ? 0 : 1;
              render();
            }
          });
          col.appendChild(hit);
        }

        // Vẽ các khối sự kiện Google Calendar gộp liên tiếp (click để sửa comment)
        const blocks = extractBlocks(matrix[d]);
        for (const blk of blocks) {
          const el = document.createElement("div");
          const kind = d >= 5 ? "weekend" : (blk.start < 24 ? "morning" : "afternoon");
          const topPx = blk.start * SLOT_PX + 2;
          const heightPx = Math.max(SLOT_PX - 2, (blk.end - blk.start) * SLOT_PX - 4);
          el.className = `gcal-block ${kind}` + (heightPx < 30 ? " compact" : "");
          el.style.top = `${topPx}px`;
          el.style.height = `${heightPx}px`;
          el.title = "Nhấn để thêm hoặc đổi ghi chú cho khung giờ này";

          const noteKey = `${d}_${blk.start}_${blk.end}`;
          const customNote = resolveBlockNote(d, blk);

          el.addEventListener("click", (e) => {
            e.stopPropagation();
            openNoteModal(d, blk, weekDates[d], customNote);
          });

          const hrs = ((blk.end - blk.start) / 2).toFixed(1);
          const topBar = document.createElement("div");
          topBar.className = "gcal-block-top";
          const timeSpan = document.createElement("span");
          timeSpan.textContent = `${slotToTime(blk.start)}–${slotToTime(blk.end)}`;
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "gcal-block-del";
          delBtn.title = "Xóa khung giờ này";
          delBtn.textContent = "×";
          delBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            for (let s = blk.start; s < blk.end; s++) matrix[d][s] = 0;
            delete blockNotes[noteKey];
            saveNotes();
            render();
          });
          topBar.appendChild(timeSpan);
          topBar.appendChild(delBtn);
          el.appendChild(topBar);

          if (heightPx >= 36) {
            const noteEl = document.createElement("div");
            noteEl.className = "gcal-block-note";
            noteEl.textContent = customNote || (d >= 5 ? "Cuối tuần" : (blk.start < 24 ? "Khung cho phép" : "Chiều / Tối"));
            el.appendChild(noteEl);

            if (heightPx >= 56) {
              const sub = document.createElement("div");
              sub.className = "gcal-block-sub";
              sub.textContent = `${hrs}h`;
              el.appendChild(sub);
            }
          }

          col.appendChild(el);
        }

        grid.appendChild(col);
      }

      const scrollBody = document.createElement("div");
      scrollBody.className = "gcal-scroll-body";
      scrollBody.appendChild(grid);

      container.innerHTML = "";
      container.appendChild(toolbar);
      container.appendChild(mobileDaysBar);
      container.appendChild(scrollBody);
      if (!initialScrolled) {
        scrollBody.scrollTop = 6 * 2 * SLOT_PX; // Mặc định cuộn tới 06:00 sáng
        initialScrolled = true;
      } else {
        scrollBody.scrollTop = prevScrollTop;
      }
      syncInput();
    }

    container.addEventListener("pointermove", (e) => {
      if (!dragging || dragDay < 0) return;
      const dayCol = container.querySelector(`.gcal-day-col[data-day="${dragDay}"]`);
      if (!dayCol) return;
      const rect = dayCol.getBoundingClientRect();
      const s = Math.min(47, Math.max(0, Math.floor((e.clientY - rect.top) / SLOT_PX)));
      if (matrix[dragDay][s] !== paintValue) {
        matrix[dragDay][s] = paintValue;
        render();
      }
    });

    const stopDrag = (e) => {
      if (dragging && e && e.pointerId !== undefined) {
        try {
          container.releasePointerCapture(e.pointerId);
        } catch (_) {
          /* ignore */
        }
      }
      dragging = false;
      dragDay = -1;
    };
    document.addEventListener("pointerup", stopDrag);
    document.addEventListener("pointercancel", stopDrag);

    let lastNarrow = window.innerWidth <= 720;
    window.addEventListener("resize", () => {
      const nowNarrow = window.innerWidth <= 720;
      if (nowNarrow !== lastNarrow) {
        lastNarrow = nowNarrow;
        render();
      }
    });

    const presetStudyBtn = document.getElementById("preset-study-hours");
    if (presetStudyBtn) {
      presetStudyBtn.addEventListener("click", () => {
        matrix = Array.from({ length: 7 }, () =>
          Array.from({ length: 48 }, (_, idx) => (idx >= 14 && idx <= 41 ? 1 : 0))
        );
        render();
      });
    }

    const presetWeekendBtn = document.getElementById("preset-weekend-relaxed");
    if (presetWeekendBtn) {
      presetWeekendBtn.addEventListener("click", () => {
        matrix = Array.from({ length: 7 }, (_, day) =>
          Array.from({ length: 48 }, (_, idx) => {
            const endSlot = day >= 5 ? 43 : 41; // Ngày thường 07:00–21:00, T7/CN tới 22:00
            return idx >= 14 && idx <= endSlot ? 1 : 0;
          })
        );
        render();
      });
    }

    const presetClearBtn = document.getElementById("preset-clear-all");
    if (presetClearBtn) {
      presetClearBtn.addEventListener("click", () => {
        matrix = Array.from({ length: 7 }, () => Array(48).fill(0));
        render();
      });
    }

    render();
  }

  // 3. Đếm ngược mã ghép đôi 8 ký tự (10 phút) & nút sao chép
  function initEnrollCountdown() {
    const el = document.getElementById("enroll-countdown");
    if (el) {
      let remaining = parseInt(el.dataset.seconds || "600", 10);
      const tick = () => {
        if (remaining <= 0) {
          el.textContent = "Mã đã hết hạn — hãy tạo mã mới.";
          return;
        }
        const m = Math.floor(remaining / 60);
        const s = remaining % 60;
        el.textContent = `Còn hiệu lực: ${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
        remaining -= 1;
        setTimeout(tick, 1000);
      };
      tick();
    }

    const copyBtn = document.getElementById("copy-enroll-code");
    const codeBox = document.getElementById("enroll-code-value");
    if (copyBtn && codeBox && navigator.clipboard) {
      copyBtn.addEventListener("click", () => {
        navigator.clipboard
          .writeText(codeBox.textContent.trim())
          .then(() => {
            copyBtn.textContent = "Đã sao chép!";
            setTimeout(() => { copyBtn.textContent = "Sao chép mã"; }, 1800);
          })
          .catch(() => {
            copyBtn.textContent = "Hãy bôi đen mã để chép";
            setTimeout(() => { copyBtn.textContent = "Sao chép mã"; }, 2200);
          });
      });
    }
  }

  // 4. Xác nhận trước các thao tác nhạy cảm (CSP-safe qua data-confirm, không dùng inline script)
  function initConfirmForms() {
    const forms = document.querySelectorAll("form[data-confirm], #wipe-data-form");
    forms.forEach((form) => {
      form.addEventListener("submit", (e) => {
        const msg =
          form.dataset.confirm ||
          "Bạn chắc chắn muốn XÓA TOÀN BỘ dữ liệu hoạt động của trẻ trên cả OGK-Server và bộ nhớ đệm OGK-Agent? (Thiết bị vẫn giữ ghép đôi). Thao tác này không thể hoàn tác.";
        if (!window.confirm(msg)) {
          e.preventDefault();
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initSidebarDrawer();
    initScheduleMatrix();
    initEnrollCountdown();
    initConfirmForms();
  });
})();
