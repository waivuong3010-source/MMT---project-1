/* OGK Dashboard Interactive Helpers — Tabler-Style UI (Thành viên 3) */
(function () {
  "use strict";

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

  // 2. Ma trận lịch tuần 7x48 (30 phút/ô) + thống kê tổng số giờ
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
    let dragging = false;
    let paintValue = 1;

    function syncInput() {
      hiddenInput.value = JSON.stringify(matrix);
      if (counterEl) {
        let totalSlots = 0;
        for (let d = 0; d < 7; d++) {
          for (let s = 0; s < 48; s++) totalSlots += matrix[d][s] ? 1 : 0;
        }
        counterEl.textContent = `Tổng khung cho phép: ${(totalSlots / 2).toFixed(1)} giờ / tuần`;
      }
    }

    function render() {
      const table = document.createElement("table");
      table.className = "schedule-table";

      const thead = document.createElement("thead");
      const headRow = document.createElement("tr");
      const corner = document.createElement("th");
      corner.textContent = "Ngày";
      headRow.appendChild(corner);
      for (let h = 0; h < 24; h++) {
        const th = document.createElement("th");
        th.colSpan = 2;
        th.textContent = String(h).padStart(2, "0");
        headRow.appendChild(th);
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (let d = 0; d < 7; d++) {
        const tr = document.createElement("tr");
        const dayTh = document.createElement("th");
        dayTh.textContent = days[d];
        tr.appendChild(dayTh);

        for (let slot = 0; slot < 48; slot++) {
          const td = document.createElement("td");
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "schedule-cell" + (matrix[d][slot] ? " allowed" : "");
          const hh = String(Math.floor(slot / 2)).padStart(2, "0");
          const mm = slot % 2 === 0 ? "00" : "30";
          btn.title = `${days[d]} ${hh}:${mm}`;

          const toggleCell = (val) => {
            matrix[d][slot] = val;
            btn.classList.toggle("allowed", Boolean(val));
            syncInput();
          };

          btn.addEventListener("mousedown", (e) => {
            e.preventDefault();
            dragging = true;
            paintValue = matrix[d][slot] ? 0 : 1;
            toggleCell(paintValue);
          });
          btn.addEventListener("mouseenter", () => {
            if (dragging) toggleCell(paintValue);
          });
          btn.addEventListener("click", (e) => e.preventDefault());

          td.appendChild(btn);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);

      container.innerHTML = "";
      container.appendChild(table);
      syncInput();
    }

    document.addEventListener("mouseup", () => {
      dragging = false;
    });

    const presetStudyBtn = document.getElementById("preset-study-hours");
    if (presetStudyBtn) {
      presetStudyBtn.addEventListener("click", () => {
        matrix = Array.from({ length: 7 }, () =>
          Array.from({ length: 48 }, (_, idx) => (idx >= 14 && idx <= 40 ? 1 : 0))
        );
        render();
      });
    }

    const presetWeekendBtn = document.getElementById("preset-weekend-relaxed");
    if (presetWeekendBtn) {
      presetWeekendBtn.addEventListener("click", () => {
        matrix = Array.from({ length: 7 }, (_, day) =>
          Array.from({ length: 48 }, (_, idx) => {
            const endSlot = day >= 5 ? 42 : 40; // T7/CN tới 21:30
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
        navigator.clipboard.writeText(codeBox.textContent.trim()).then(() => {
          copyBtn.textContent = "Đã sao chép!";
          setTimeout(() => { copyBtn.textContent = "Sao chép mã"; }, 1800);
        });
      });
    }
  }

  // 4. Xác nhận trước khi xóa toàn bộ dữ liệu của trẻ
  function initWipeConfirm() {
    const form = document.getElementById("wipe-data-form");
    if (!form) return;
    form.addEventListener("submit", (e) => {
      const ok = window.confirm(
        "Bạn chắc chắn muốn XÓA TOÀN BỘ dữ liệu của trẻ trên cả OGK-Server và bộ nhớ đệm OGK-Agent? Thao tác này không thể hoàn tác."
      );
      if (!ok) e.preventDefault();
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initSidebarDrawer();
    initScheduleMatrix();
    initEnrollCountdown();
    initWipeConfirm();
  });
})();
