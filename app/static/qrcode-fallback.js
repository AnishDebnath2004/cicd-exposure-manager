// Fallback to CDN if local /static/qrcode.min.js fails to load
(function () {
  if (typeof QRCode === 'undefined' && !window.QRCode) {
    var s = document.createElement('script');
    s.src = 'https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js';
    document.head.appendChild(s);
  }
})();
