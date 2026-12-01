// The floating Nex gyroscope on the home page: tilts gently toward the pointer and pauses when
// the hero is off screen. Motion stays off for people who ask for reduced motion.
(function () {
  "use strict";
  const hero = document.querySelector(".hero");
  const tilt = hero && hero.querySelector(".gyro-tilt");
  // Suggest the download for this computer in every download row (The Nex and NexWard);
  // the other system's button stays one click away.
  const ua = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
  const os = /mac/i.test(ua) ? "mac" : /win/i.test(ua) ? "windows" : "";
  if (os) {
    document.querySelectorAll(".dl-row").forEach((row) => {
      const match = row.querySelector(`[data-os="${os}"]`);
      if (!match) return;
      match.classList.add("match");
      row.classList.add("suggested");
      row.prepend(match);
    });
  }
  if (!tilt) return;
  if ("IntersectionObserver" in window) {
    new IntersectionObserver(([entry]) => hero.classList.toggle("paused", !entry.isIntersecting)).observe(hero);
  }
  if (matchMedia("(prefers-reduced-motion: reduce)").matches || !matchMedia("(pointer: fine)").matches) return;
  let goalX = 0, goalY = 0, x = 0, y = 0, frame = 0;
  const step = () => {
    x += (goalX - x) * 0.08;
    y += (goalY - y) * 0.08;
    tilt.style.setProperty("--tx", `${y.toFixed(2)}deg`);
    tilt.style.setProperty("--ty", `${x.toFixed(2)}deg`);
    frame = Math.abs(goalX - x) + Math.abs(goalY - y) > 0.05 ? requestAnimationFrame(step) : 0;
  };
  hero.addEventListener("pointermove", (e) => {
    const r = hero.getBoundingClientRect();
    goalX = ((e.clientX - r.left) / r.width - 0.5) * 22;
    goalY = -((e.clientY - r.top) / r.height - 0.5) * 16;
    if (!frame) frame = requestAnimationFrame(step);
  });
  hero.addEventListener("pointerleave", () => {
    goalX = goalY = 0;
    if (!frame) frame = requestAnimationFrame(step);
  });
})();
