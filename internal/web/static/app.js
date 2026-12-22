// ClassicPanel Enhanced UI helper: live dashboard tile filter
(function () {
    document.addEventListener("DOMContentLoaded", function () {
        var input = document.getElementById("daTileFilter");
        if (!input) return;
        input.addEventListener("input", function () {
            var q = input.value.trim().toLowerCase();
            var tiles = document.querySelectorAll(".da-tile");
            tiles.forEach(function (el) {
                var txt = (el.textContent || "").toLowerCase();
                if (!q || txt.indexOf(q) !== -1) {
                    el.classList.remove("hidden-tile");
                } else {
                    el.classList.add("hidden-tile");
                }
            });
            document.querySelectorAll(".da-cat-section").forEach(function (sec) {
                var visible = sec.querySelectorAll(".da-tile:not(.hidden-tile)").length;
                sec.style.display = visible > 0 ? "" : "none";
            });
        });
    });
})();
