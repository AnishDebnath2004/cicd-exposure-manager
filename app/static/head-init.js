(function () {
      try {
        const theme = localStorage.getItem('shieldci_theme') || localStorage.getItem('shieldci_platform_default_theme') || 'cyber-dark';
        if (theme === 'light') {
          document.documentElement.classList.remove('dark');
          document.documentElement.classList.add('light-mode');
        } else {
          document.documentElement.classList.add('dark');
        }
      } catch (e) { }
    })();
