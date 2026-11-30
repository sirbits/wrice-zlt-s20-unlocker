// Frameless-window drag: starts after the pointer moves 4px so clicks on
// buttons still register. Mirrors the MyExe VPN stack drag.
(function () {
  var key = (document.currentScript && document.currentScript.dataset.key) || "main";
  var sx = 0, sy = 0, armed = false;
  function skip(e){
    var t = e.target;
    if (!t || !t.closest) return false;
    return !!t.closest('button,input,textarea,select,[contenteditable]');
  }
  addEventListener('mousedown', function (e){
    armed = e.button === 0 && !skip(e); sx = e.screenX; sy = e.screenY;
  }, true);
  addEventListener('mousemove', function (e){
    if (!armed) return;
    if (!(e.buttons & 1)) { armed = false; return; }
    if (Math.abs(e.screenX - sx) + Math.abs(e.screenY - sy) < 4) return;
    armed = false;
    var a = window.pywebview && window.pywebview.api;
    if (a && a.begin_drag) a.begin_drag(key);
  }, true);
  addEventListener('mouseup', function (){ armed = false; }, true);
})();
