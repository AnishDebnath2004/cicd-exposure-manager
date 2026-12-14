let currentScanData = null;
    let selectedZipFile = null;
    let currentAssetCategory = 'repository';
    let currentRepoSubmode = 'git';
    let severityChartInst = null;
    let categoryChartInst = null;

    // ==============================================================
    // Master Navigation & Product-Led Homepage Management
    // ==============================================================
    let currentMainTab = 'home';
    let currentUserActiveSubTab = 'domain1';

    function switchNavTab(tabName) {
      const isAdmin = currentUser && currentUser.role === 'admin';

      if (tabName === 'admin') {
        if (!isAdmin) {
          showToast("Access Restricted: Administrator privileges required.", "error");
          switchNavTab('home');
          return;
        }
        currentMainTab = 'admin';
      } else if (tabName === 'home') {
        currentMainTab = 'home';
      } else if (['domain1', 'domain2', 'domain3', 'portal', 'settings', 'history'].includes(tabName)) {
        currentMainTab = 'user';
        currentUserActiveSubTab = tabName;
      } else if (tabName === 'user') {
        currentMainTab = 'user';
        if (!currentUserActiveSubTab) {
          currentUserActiveSubTab = 'domain1';
        }
      } else if (tabName === 'docs' || tabName === 'documentation') {
        currentMainTab = 'docs';
      }

      // Security check: If currentMainTab is admin but user is not admin, redirect
      if (currentMainTab === 'admin' && !isAdmin) {
        currentMainTab = 'home';
      }

      // Toggle top-level section visibility
      const homeSec = document.getElementById('section-home');
      const userSec = document.getElementById('section-user');
      const adminSec = document.getElementById('section-admin');
      const docsSec = document.getElementById('section-docs');
      const showcaseSec = document.getElementById('platformShowcaseSection');
      const quickSwitcher = document.getElementById('quickSwitcherBar');
      const homeNavBtn = document.getElementById('navTab-home');
      const userNavBtn = document.getElementById('navTab-user');
      const docsNavBtn = document.getElementById('navTab-docs');
      const adminNavBtn = document.getElementById('navTab-admin');
      const userSubBtn = document.getElementById('subQuickTab-user');
      const adminSubBtn = document.getElementById('subQuickTab-admin');

      if (adminNavBtn) {
        if (currentMainTab === 'admin') {
          adminNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-bold transition-all duration-200 bg-amber-500/20 text-amber-300 border border-amber-500/40 flex items-center gap-1.5 whitespace-nowrap shadow-sm";
        } else {
          adminNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-amber-400 hover:text-amber-300 hover:bg-amber-500/10 border border-transparent hover:border-amber-500/30 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap";
        }
      }

      if (adminSubBtn) {
        if (currentMainTab === 'admin') {
          adminSubBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition flex items-center gap-1.5 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25 border border-amber-400/50";
        } else {
          adminSubBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-semibold transition flex items-center gap-1.5 text-amber-400 hover:text-amber-300 hover:bg-amber-500/10 border border-amber-500/30";
        }
      }

      if (currentMainTab === 'home') {
        if (homeSec) homeSec.classList.remove('hidden');
        if (userSec) userSec.classList.add('hidden');
        if (adminSec) adminSec.classList.add('hidden');
        if (docsSec) docsSec.classList.add('hidden');
        if (showcaseSec) showcaseSec.classList.add('hidden');
        if (quickSwitcher) quickSwitcher.classList.add('hidden');

        if (homeNavBtn) {
          homeNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-bold transition-all duration-200 bg-indigo-600/20 text-white border border-indigo-500/30 flex items-center gap-1.5 whitespace-nowrap shadow-sm";
        }
        if (userNavBtn) {
          userNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (docsNavBtn) {
          docsNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
      } else if (currentMainTab === 'user') {
        if (homeSec) homeSec.classList.add('hidden');
        if (userSec) userSec.classList.remove('hidden');
        if (adminSec) adminSec.classList.add('hidden');
        if (docsSec) docsSec.classList.add('hidden');
        if (quickSwitcher) quickSwitcher.classList.remove('hidden');

        if (homeNavBtn) {
          homeNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (userNavBtn) {
          userNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-bold transition-all duration-200 bg-indigo-600/20 text-white border border-indigo-500/30 flex items-center gap-1.5 whitespace-nowrap shadow-sm";
        }
        if (docsNavBtn) {
          docsNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }

        if (userSubBtn) {
          userSubBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition flex items-center gap-1.5 bg-gradient-to-r from-indigo-600 to-indigo-500 text-white shadow-md shadow-indigo-600/25 border border-indigo-400/40";
        }

        switchUserSubTab(currentUserActiveSubTab, true);
        if (tabName === 'settings' || tabName === 'history' || tabName === 'portal') {
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }
      } else if (currentMainTab === 'docs') {
        if (homeSec) homeSec.classList.add('hidden');
        if (userSec) userSec.classList.add('hidden');
        if (adminSec) adminSec.classList.add('hidden');
        if (docsSec) docsSec.classList.remove('hidden');
        if (showcaseSec) showcaseSec.classList.add('hidden');
        if (quickSwitcher) quickSwitcher.classList.add('hidden');

        if (homeNavBtn) {
          homeNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (userNavBtn) {
          userNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (docsNavBtn) {
          docsNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-bold transition-all duration-200 bg-emerald-600/20 text-emerald-300 border border-emerald-500/40 flex items-center gap-1.5 whitespace-nowrap shadow-sm";
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
      } else if (currentMainTab === 'admin') {
        if (homeSec) homeSec.classList.add('hidden');
        if (userSec) userSec.classList.add('hidden');
        if (adminSec) adminSec.classList.remove('hidden');
        if (docsSec) docsSec.classList.add('hidden');
        if (showcaseSec) showcaseSec.classList.add('hidden');
        if (quickSwitcher) quickSwitcher.classList.remove('hidden');

        if (homeNavBtn) {
          homeNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (userNavBtn) {
          userNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (docsNavBtn) {
          docsNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all duration-200 flex items-center gap-1.5 whitespace-nowrap border border-transparent";
        }
        if (adminNavBtn) {
          adminNavBtn.className = "nav-tab-btn px-3 py-1.5 rounded-lg text-xs font-bold transition-all duration-200 bg-amber-500/20 text-amber-300 border border-amber-500/40 flex items-center gap-1.5 whitespace-nowrap shadow-sm";
        }

        if (userSubBtn) {
          userSubBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-semibold transition flex items-center gap-1.5 text-slate-400 hover:text-slate-200 hover:bg-surface-850";
        }
        if (adminSubBtn) {
          adminSubBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition flex items-center gap-1.5 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25 border border-amber-400/50";
        }

        // Section 4 (Admin) Access Control View Management
        const isAdmin = currentUser && currentUser.role === 'admin';
        const gateBox = document.getElementById('adminGateBox');
        const mainContent = document.getElementById('adminMainContent');
        if (gateBox && mainContent) {
          if (isAdmin) {
            gateBox.classList.add('hidden');
            mainContent.classList.remove('hidden');
            loadAdminUsers();
            loadSchedules();
            loadSettings();
          } else {
            gateBox.classList.remove('hidden');
            mainContent.classList.add('hidden');
          }
        }
      }

      updateAuthUI();
      updateDomainLockUI();
      updateHeaderSettingsBtnState();
    }


    function updateHeaderSettingsBtnState() {
      const hdrSettingsBtn = document.getElementById('headerSettingsBtn');
      if (!hdrSettingsBtn) return;
      const settingsActive = currentMainTab === 'user' && (currentUserActiveSubTab === 'settings' || currentUserActiveSubTab === 'portal');
      hdrSettingsBtn.className = settingsActive
        ? "p-1.5 px-2.5 rounded-xl text-xs font-bold text-white bg-purple-600/30 border border-purple-500/50 transition-all flex items-center gap-1 shadow-sm"
        : "p-1.5 px-2.5 rounded-xl text-xs font-semibold text-slate-300 hover:text-white bg-surface-900/90 hover:bg-purple-500/15 border border-slate-700/80 hover:border-purple-500/40 transition-all flex items-center gap-1";
    }


    function simulateHomeAutoPatch() {
      const btn = document.getElementById('homeSimulatePatchBtn');
      const badge = document.getElementById('homeAutoPatchBadge');
      const diffBadge = document.getElementById('diffSimulationBadge');
      const cockpitPes = document.getElementById('cockpitPesVal');
      const gateStatus = document.getElementById('cockpitGateStatus');

      if (btn) {
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin text-slate-950"></i> <span>Applying Patch...</span>`;
      }

      setTimeout(() => {
        if (btn) {
          btn.innerHTML = `<i class="fa-solid fa-check text-slate-950"></i> <span>Patch Applied!</span>`;
          btn.className = "w-full sm:w-auto px-4 py-2 rounded-xl text-xs font-bold text-slate-950 bg-emerald-400 hover:bg-emerald-300 transition-all flex items-center justify-center gap-2 cursor-pointer";
        }
        if (badge) {
          badge.innerText = "✓ Hardened Patch Applied";
          badge.className = "text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40";
        }
        if (diffBadge) {
          diffBadge.innerText = "✓ Patch Verified & Pinned";
          diffBadge.className = "text-emerald-400 font-bold";
        }
        if (cockpitPes) {
          cockpitPes.innerText = "12";
          cockpitPes.classList.remove('text-rose-500');
          cockpitPes.classList.add('text-emerald-400');
        }
        if (gateStatus) {
          gateStatus.innerHTML = `<i class="fa-solid fa-circle-check text-emerald-400"></i> <span class="text-emerald-300 font-bold">Gate Action: Deployment Allowed (PES: 12/100)</span>`;
        }
        showToast("1-Click Self-Healing Simulated: PES dropped from 84 to 12 (PASSED)!", "success");
      }, 700);
    }


    function switchCliTab(tabKey) {
      const tabs = ['terminal', 'github', 'gitlab'];
      tabs.forEach(t => {
        const btn = document.getElementById(`cliTabBtn-${t}`);
        if (btn) {
          btn.className = "px-3 py-1.5 rounded-lg text-xs font-mono font-semibold text-slate-400 hover:text-slate-200 transition cursor-pointer";
        }
      });

      const activeBtn = document.getElementById(`cliTabBtn-${tabKey}`);
      if (activeBtn) {
        activeBtn.className = "px-3 py-1.5 rounded-lg text-xs font-mono font-bold bg-indigo-600 text-white transition cursor-pointer";
      }

      const contentBox = document.getElementById('cliSnippetContent');
      if (!contentBox) return;

      if (tabKey === 'terminal') {
        contentBox.innerHTML = `<code class="text-emerald-400"># Audit local codebase with maximum PES threshold of 60</code>
python -m app.cli scan ./my-project --max-pes 60 --fail-on-critical

<code class="text-emerald-400"># Audit remote Git repo and output unified Git patch</code>
python -m app.cli scan https://github.com/my-org/api.git --output patch

<code class="text-emerald-400"># Audit live Web perimeter and database infrastructure</code>
python -m app.cli web https://api.staging.company.com
python -m app.cli db postgresql://readonly:pass@db.internal:5432/app`;
      } else if (tabKey === 'github') {
        contentBox.innerHTML = `<code class="text-emerald-400"># .github/workflows/shieldci.yml - Automated CI/CD Gate</code>
name: ShieldCI Exposure Gate
on: [push, pull_request]

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Run ShieldCI Exposure Audit
        run: |
          pip install -r requirements.txt
          python -m app.cli scan . --max-pes 60 --fail-on-critical --output patch`;
      } else if (tabKey === 'gitlab') {
        contentBox.innerHTML = `<code class="text-emerald-400"># .gitlab-ci.yml - Tri-Vector Pipeline Gate</code>
stages:
  - test
  - security

shieldci_audit:
  stage: security
  image: python:3.11-slim
  script:
    - pip install -r requirements.txt
    - python -m app.cli scan . --max-pes 60 --fail-on-critical
  artifacts:
    when: always
    paths:
      - shieldci-remediation.patch`;
      }
    }

    function copyCliSnippet() {
      const contentBox = document.getElementById('cliSnippetContent');
      if (!contentBox) return;
      const text = contentBox.innerText;
      navigator.clipboard.writeText(text).then(() => {
        const btn = document.getElementById('cliCopyBtn');
        if (btn) {
          btn.innerHTML = `<i class="fa-solid fa-check text-emerald-400"></i> <span>Copied!</span>`;
          setTimeout(() => {
            btn.innerHTML = `<i class="fa-regular fa-copy"></i> <span>Copy Code</span>`;
          }, 2000);
        }
        showToast("Snippet copied to clipboard!", "success");
      }).catch(() => {
        showToast("Could not copy to clipboard", "warning");
      });
    }


    function toggleFaq(faqId) {
      const ans = document.getElementById(`faqAns-${faqId}`);
      const icon = document.getElementById(`faqIcon-${faqId}`);
      if (ans) {
        const isHidden = ans.classList.contains('hidden');
        if (isHidden) {
          ans.classList.remove('hidden');
          if (icon) icon.className = "fa-solid fa-chevron-up text-xs text-indigo-400 transition-transform";
        } else {
          ans.classList.add('hidden');
          if (icon) icon.className = "fa-solid fa-chevron-down text-xs text-slate-400 transition-transform";
        }
      }
    }

    function switchUserSettingsInnerTab(innerTab = 'general') {
      const targetTab = (innerTab === 'history' || innerTab === 'portal') ? 'history' : 'general';
      const generalPanel = document.getElementById('userSettingsSubPanel-general');
      const historyPanel = document.getElementById('userSettingsSubPanel-history');
      const generalBtn = document.getElementById('userSettingsSubTab-general');
      const historyBtn = document.getElementById('userSettingsSubTab-history');

      if (generalPanel) generalPanel.classList.toggle('hidden', targetTab !== 'general');
      if (historyPanel) historyPanel.classList.toggle('hidden', targetTab !== 'history');

      if (generalBtn) {
        generalBtn.className = targetTab === 'general'
          ? "px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-indigo-600 to-indigo-500 text-white shadow-md shadow-indigo-600/25 border border-indigo-400/40"
          : "px-3.5 py-1.5 rounded-xl text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all flex items-center gap-2";
      }
      if (historyBtn) {
        historyBtn.className = targetTab === 'history'
          ? "px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-indigo-600 to-indigo-500 text-white shadow-md shadow-indigo-600/25 border border-indigo-400/40"
          : "px-3.5 py-1.5 rounded-xl text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all flex items-center gap-2";
      }

      if (targetTab === 'history') {
        loadUserScanHistory();
      } else {
        updateUserSettingsUI(true);
      }
    }

    function switchUserSubTab(subTab, force = false) {
      currentUserActiveSubTab = subTab;
      const topSubtabs = ['domain1', 'domain2', 'domain3', 'settings'];
      topSubtabs.forEach(s => {
        const panel = document.getElementById(`userSubPanel-${s}`);
        const btn = document.getElementById(`userSubTab-${s}`);
        if (panel) panel.classList.add('hidden');
        if (btn) {
          btn.className = "px-3.5 py-1.5 rounded-xl text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-surface-850 transition-all flex items-center gap-2";
        }
      });

      const resolvedTopTab = (subTab === 'portal' || subTab === 'history') ? 'settings' : subTab;
      const activePanel = document.getElementById(`userSubPanel-${resolvedTopTab}`);
      const activeBtn = document.getElementById(`userSubTab-${resolvedTopTab}`);
      if (activePanel) activePanel.classList.remove('hidden');
      if (activeBtn) {
        if (resolvedTopTab === 'domain1') {
          activeBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-indigo-600 to-indigo-500 text-white shadow-md shadow-indigo-600/25 border border-indigo-400/40";
        } else if (resolvedTopTab === 'domain2') {
          activeBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-sky-600 to-sky-500 text-white shadow-md shadow-sky-600/25 border border-sky-400/40";
        } else if (resolvedTopTab === 'domain3') {
          activeBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-emerald-600 to-teal-600 text-white shadow-md shadow-emerald-600/25 border border-emerald-400/40";
        } else {
          activeBtn.className = "px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-purple-600 to-indigo-600 text-white shadow-md shadow-purple-600/25 border border-purple-400/40";
        }
      }

      // Domain Category synchronization
      if (subTab === 'domain1') {
        currentAssetCategory = 'repository';
        renderPresets('repository');
        attachResultsToDomain('repository');
      } else if (subTab === 'domain2') {
        currentAssetCategory = 'website';
        renderPresets('website');
        attachResultsToDomain('website');
      } else if (subTab === 'domain3') {
        currentAssetCategory = 'database';
        renderPresets('database');
        attachResultsToDomain('database');
      } else if (subTab === 'portal' || subTab === 'history') {
        switchUserSettingsInnerTab('history');
      } else if (subTab === 'settings') {
        switchUserSettingsInnerTab('general');
      }

      updateDomainLockUI();
      updateHeaderSettingsBtnState();
    }

    function updateDomainLockUI() {
      const isDev = currentUser && currentUser.role === 'developer';
      const assignedDom = isDev ? (currentUser.preferred_domain || 'domain_01') : null;

      const domains = [
        { key: 'domain1', id: 'domain_01', short: 'Domain 01: Code' },
        { key: 'domain2', id: 'domain_02', short: 'Domain 02: Web' },
        { key: 'domain3', id: 'domain_03', short: 'Domain 03: Cloud' }
      ];

      domains.forEach(d => {
        const subTabBtn = document.getElementById(`userSubTab-${d.key}`);
        const prefBadge = document.getElementById(`${d.key}PrefBadge`);
        if (prefBadge) {
          if (isDev && assignedDom === d.id) {
            prefBadge.classList.remove('hidden');
          } else {
            prefBadge.classList.add('hidden');
          }
        }

        if (subTabBtn) {
          const lock = subTabBtn.querySelector('.domain-subtab-lock');
          if (lock) lock.remove();
          const badge = subTabBtn.querySelector('.domain-subtab-assigned');
          if (badge) badge.remove();

          if (isDev && assignedDom === d.id) {
            subTabBtn.insertAdjacentHTML('beforeend', '<span class="domain-subtab-assigned ml-1 px-1.5 py-0.5 rounded text-[9px] font-mono bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 font-semibold">Primary</span>');
          }
          subTabBtn.classList.remove('opacity-60');
          subTabBtn.removeAttribute('title');
        }
      });

      // Update userSectionHeaderStatus badge
      const headerStatus = document.getElementById('userSectionHeaderStatus');
      if (headerStatus) {
        if (!currentUser) {
          headerStatus.innerHTML = `<span class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-800/80 text-slate-400 border border-slate-700/60"><i class="fa-solid fa-user-clock mr-1 text-slate-400"></i> Guest Workspace</span>`;
        } else if (currentUser.role === 'developer') {
          headerStatus.innerHTML = `<span class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30"><i class="fa-solid fa-code text-indigo-400 mr-1"></i> Developer &bull; All Domains Unlocked</span>`;
        } else if (currentUser.role === 'admin') {
          headerStatus.innerHTML = `<span class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30"><i class="fa-solid fa-crown text-amber-400 mr-1"></i> Administrator Global View</span>`;
        } else {
          headerStatus.innerHTML = `<span class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"><i class="fa-solid fa-user-check text-emerald-400 mr-1"></i> User &bull; Full Access</span>`;
        }

        if (currentUser) {
          headerStatus.innerHTML += `<button data-sc-click="h_9" class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-surface-900 hover:bg-surface-850 text-slate-300 hover:text-indigo-300 border border-slate-700/80 hover:border-indigo-500/40 transition flex items-center gap-1.5 shadow-sm ml-1" title="Change Password"><i class="fa-solid fa-key text-indigo-400"></i> Change Password</button>`;
        }
      }

      // Cross domain jump buttons in domain headers
      document.querySelectorAll('.cross-domain-btn').forEach(btn => {
        btn.classList.remove('hidden');
      });
      document.querySelectorAll('.cross-domain-lock-badge').forEach(badge => {
        badge.remove();
      });
    }

    function attachResultsToDomain(category) {
      const resSec = document.getElementById('resultsSection');
      const targetContainer = document.getElementById(`domainResults-${category}`);
      if (resSec && targetContainer && currentScanData) {
        if (!currentScanData.target_type || currentScanData.target_type === category) {
          targetContainer.appendChild(resSec);
          resSec.classList.remove('hidden');
        }
      }
    }

    function executeDomainScan(category) {
      currentAssetCategory = category;
      executeScan(category);
    }

    function switchAdminSubTab(subTab) {
      const subtabs = ['overview', 'users', 'schedules', 'settings', 'mfa'];
      subtabs.forEach(s => {
        const panel = document.getElementById(`adminSubPanel-${s}`);
        const btn = document.getElementById(`adminSubTab-${s}`);
        if (panel) panel.classList.add('hidden');
        if (btn) {
          btn.className = "px-4 py-2 rounded-xl text-xs font-semibold text-slate-400 hover:text-slate-200 transition-all flex items-center gap-2";
        }
      });

      const activePanel = document.getElementById(`adminSubPanel-${subTab}`);
      const activeBtn = document.getElementById(`adminSubTab-${subTab}`);
      if (activePanel) activePanel.classList.remove('hidden');
      if (activeBtn) {
        activeBtn.className = "px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25";
      }

      if (subTab === 'users') loadAdminUsers();
      if (subTab === 'schedules') loadSchedules();
      if (subTab === 'settings') loadSettings();
      if (subTab === 'mfa') loadAdminMfa();
    }

    // Asset Category Switching: Repository | Website | Database
    function setAssetCategory(cat) {
      currentAssetCategory = cat;
      if (cat === 'repository') switchNavTab('domain1');
      else if (cat === 'website') switchNavTab('domain2');
      else if (cat === 'database') switchNavTab('domain3');
      renderPresets(cat);
    }

    // Repository Submode Switching: Git URL | ZIP Upload
    function setRepoSubmode(mode) {
      currentRepoSubmode = mode;
      const modes = ['git', 'upload'];
      modes.forEach(m => {
        const form = document.getElementById(`repoForm-${m}`);
        const btn = document.getElementById(`repoSubBtn-${m}`);
        if (form) form.classList.add('hidden');
        if (btn) {
          btn.className = "px-3 py-1 rounded-md text-xs font-semibold bg-surface-850 text-slate-400 hover:text-slate-200 border border-slate-700/60";
        }
      });

      const activeForm = document.getElementById(`repoForm-${mode}`);
      const activeBtn = document.getElementById(`repoSubBtn-${mode}`);
      if (activeForm) activeForm.classList.remove('hidden');
      if (activeBtn) {
        activeBtn.className = "px-3 py-1 rounded-md text-xs font-semibold bg-indigo-600/30 text-indigo-300 border border-indigo-500/40";
      }
    }

    // Presets Management
    function renderPresets(category) {
      const domId = category === 'website' ? 'domain2' : (category === 'database' ? 'domain3' : 'domain1');
      const container = document.getElementById('presetsContainer') || document.getElementById(`presetsContainer-${domId}`);
      if (!container) return;
      // If dynamic container exists, populate it
      container.innerHTML = `<span class="text-slate-400 font-medium mr-1"><i class="fa-solid fa-bolt text-amber-400"></i> Quick Presets:</span>`;

      if (category === 'repository') {
        container.innerHTML += `
          <button data-sc-click="h_48" class="px-2.5 py-1 rounded-md bg-surface-850 hover:bg-surface-800 text-slate-300 border border-slate-700/60 transition-all">🐙 GitHub Octocat Demo</button>
        `;
      } else if (category === 'website') {
        container.innerHTML += `
          <button data-sc-click="h_51" class="px-2.5 py-1 rounded-md bg-surface-850 hover:bg-surface-800 text-slate-300 border border-slate-700/60 transition-all">🌐 example.com (Standard)</button>
          <button data-sc-click="h_52" class="px-2.5 py-1 rounded-md bg-surface-850 hover:bg-surface-800 text-slate-300 border border-slate-700/60 transition-all">📡 httpbin.org (REST API)</button>
        `;
      } else if (category === 'database') {
        container.innerHTML += `
          <button data-sc-click="h_54" class="px-2.5 py-1 rounded-md bg-surface-850 hover:bg-surface-800 text-slate-300 border border-slate-700/60 transition-all">⚡ Local Redis (6379)</button>
          <button data-sc-click="h_55" class="px-2.5 py-1 rounded-md bg-surface-850 hover:bg-surface-800 text-slate-300 border border-slate-700/60 transition-all">🐘 PostgreSQL (5432)</button>
          <button data-sc-click="h_56" class="px-2.5 py-1 rounded-md bg-surface-850 hover:bg-surface-800 text-slate-300 border border-slate-700/60 transition-all">🔍 Elasticsearch (9200)</button>
        `;
      }
    }

    function applyPreset(preset) {
      if (preset === 'repo-github' || preset === 'repo-sample' || preset === 'repo-current') {
        switchNavTab('domain1');
        setRepoSubmode('git');
        const urlEl = document.getElementById('gitRepoUrl');
        if (urlEl) urlEl.value = 'https://github.com/octocat/Hello-World';
        const brEl = document.getElementById('gitBranch');
        if (brEl) brEl.value = 'master';
        showToast("Applied GitHub Octocat preset", "info");
      } else if (preset === 'web-example') {
        switchNavTab('domain2');
        const el = document.getElementById('webTargetUrl');
        if (el) el.value = 'https://example.com';
        showToast("Applied example.com website preset", "info");
      } else if (preset === 'web-httpbin') {
        switchNavTab('domain2');
        const el = document.getElementById('webTargetUrl');
        if (el) el.value = 'https://httpbin.org';
        showToast("Applied httpbin.org API preset", "info");
      } else if (preset === 'db-redis') {
        switchNavTab('domain3');
        const el = document.getElementById('dbTargetUri');
        if (el) el.value = 'redis://127.0.0.1:6379';
        const sel = document.getElementById('dbEngineSelect');
        if (sel) sel.value = 'redis';
        showToast("Applied local Redis preset", "info");
      } else if (preset === 'db-postgres') {
        switchNavTab('domain3');
        const el = document.getElementById('dbTargetUri');
        if (el) el.value = 'postgresql://postgres:postgres@127.0.0.1:5432/app';
        const sel = document.getElementById('dbEngineSelect');
        if (sel) sel.value = 'postgres';
        showToast("Applied PostgreSQL preset", "info");
      } else if (preset === 'db-elastic') {
        switchNavTab('domain3');
        const el = document.getElementById('dbTargetUri');
        if (el) el.value = 'http://127.0.0.1:9200';
        const sel = document.getElementById('dbEngineSelect');
        if (sel) sel.value = 'elasticsearch';
        showToast("Applied Elasticsearch preset", "info");
      }
    }

    // File Upload Handlers
    function handleFileSelect(e) {
      if (e.target.files && e.target.files[0]) {
        selectedZipFile = e.target.files[0];
        document.getElementById('uploadFileName').innerHTML = `Selected: <span class="text-indigo-400 font-mono">${escapeHtml(selectedZipFile.name)}</span> (${(selectedZipFile.size / 1024 / 1024).toFixed(2)} MB)`;
      }
    }
    function handleDragOver(e) {
      e.preventDefault();
      document.getElementById('dropZone').classList.add('border-indigo-500', 'bg-indigo-600/10');
    }
    function handleDragLeave(e) {
      e.preventDefault();
      document.getElementById('dropZone').classList.remove('border-indigo-500', 'bg-indigo-600/10');
    }
    function handleFileDrop(e) {
      e.preventDefault();
      document.getElementById('dropZone').classList.remove('border-indigo-500', 'bg-indigo-600/10');
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        selectedZipFile = e.dataTransfer.files[0];
        document.getElementById('uploadFileName').innerHTML = `Selected: <span class="text-indigo-400 font-mono">${escapeHtml(selectedZipFile.name)}</span> (${(selectedZipFile.size / 1024 / 1024).toFixed(2)} MB)`;
      }
    }

    // Helper to extract clear, readable error messages from backend responses
    async function extractErrorMessage(response, defaultMsg = "Scan request failed") {
      let msg = "";
      try {
        const data = await response.clone().json();
        if (typeof data.detail === 'string') {
          msg = data.detail;
        } else if (Array.isArray(data.detail)) {
          msg = data.detail.map(d => `${d.loc ? d.loc.slice(-1) + ': ' : ''}${d.msg}`).join(', ');
        } else if (data.message) {
          msg = data.message;
        } else if (data.error) {
          msg = data.error;
        }
      } catch (_) {
        try {
          const text = await response.text();
          if (text && text.length < 250 && !text.includes('<!DOCTYPE') && !text.includes('<html')) {
            msg = text.trim();
          }
        } catch (_) { }
      }

      if (response.status === 429) {
        return msg || "Guest daily scan quota exceeded (5 scans/day). Please sign in or create an account for unlimited scans.";
      }
      if (response.status === 504) {
        return "Scan timed out (HTTP 504). The target repository is large or the host serverless timeout was reached. Try specifying a branch or uploading a ZIP.";
      }
      if (response.status === 502) {
        return "Server Bad Gateway (HTTP 502). The backend scanner service is restarting or temporarily unavailable.";
      }
      if (response.status === 404) {
        return msg || "Target repository or endpoint not found (HTTP 404). Please verify the Git URL or branch name.";
      }
      return msg || `${defaultMsg} (HTTP ${response.status}).`;
    }

    // Universal Scan Execution
    async function executeScan(category) {
      if (category) {
        currentAssetCategory = category;
      }

      // Guest Quota Guard
      if (!currentUser && currentQuota && currentQuota.remaining_scans <= 0) {
        showToast("Daily guest scan quota reached (5/5). Please sign in for unlimited scans.", "error");
        openAuthModal('signup');
        return;
      }

      let domainKey = 'domain1';
      let defaultBtnHtml = '<i class="fa-solid fa-bolt-lightning text-amber-300"></i> Audit Code Repository &amp; CI/CD';
      if (currentAssetCategory === 'website') {
        domainKey = 'domain2';
        defaultBtnHtml = '<i class="fa-solid fa-radar text-amber-300"></i> Audit Web &amp; API Perimeter';
      } else if (currentAssetCategory === 'database') {
        domainKey = 'domain3';
        defaultBtnHtml = '<i class="fa-solid fa-shield-cat text-amber-300"></i> Audit Database Infrastructure';
      }

      const btn = document.getElementById(`scanBtn-${domainKey}`) || document.getElementById('scanBtn');
      const progressBox = document.getElementById(`scanProgressBox-${domainKey}`) || document.getElementById('scanProgressBox');
      const progressMsg = document.getElementById(`scanProgressMsg-${domainKey}`) || document.getElementById('scanProgressMsg');
      const progressBar = document.getElementById(`scanProgressBar-${domainKey}`) || document.getElementById('scanProgressBar');
      const failSeverityEl = document.getElementById('failSeverityInput');
      const failSeverity = failSeverityEl ? failSeverityEl.value : 'HIGH';
      const maxPesEl = document.getElementById('maxPesInput');
      const maxPes = maxPesEl ? (parseFloat(maxPesEl.value) || 60.0) : 60.0;

      const setProgress = (width, msgHtml) => {
        if (progressBar) progressBar.style.width = width;
        if (progressMsg && msgHtml) progressMsg.innerHTML = msgHtml;
      };

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Auditing Asset...`;
      }
      if (progressBox) progressBox.classList.remove('hidden');
      setProgress('20%', `<i class="fa-solid fa-spinner fa-spin"></i> Initializing scan engine...`);

      try {
        let response;

        if (currentAssetCategory === 'website') {
          const urlInput = document.getElementById('webTargetUrl');
          const url = urlInput ? urlInput.value.trim() : '';
          if (!url) throw new Error("Please enter a website or API URL (e.g. https://example.com) or click a Preset.");
          setProgress('50%', `<i class="fa-solid fa-globe fa-fade"></i> Inspecting SSL/TLS, headers, and endpoints for ${escapeHtml(url)}...`);

          response = await fetch('/api/scan', {
            method: 'POST',
            headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({
              target: url,
              target_type: 'website',
              fail_on_severity: failSeverity,
              max_allowed_pes: maxPes
            })
          });

        } else if (currentAssetCategory === 'database') {
          const dbInput = document.getElementById('dbTargetUri');
          const target = dbInput ? dbInput.value.trim() : '';
          const engineSelect = document.getElementById('dbEngineSelect');
          const engine = engineSelect ? (engineSelect.value || null) : null;
          if (!target) throw new Error("Please enter a database connection URI or host:port (e.g. redis://127.0.0.1:6379) or click a Preset.");
          setProgress('50%', `<i class="fa-solid fa-database fa-fade"></i> Auditing database posture, port exposure, and credentials...`);

          response = await fetch('/api/scan', {
            method: 'POST',
            headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({
              target: target,
              target_type: 'database',
              db_type: engine,
              fail_on_severity: failSeverity,
              max_allowed_pes: maxPes
            })
          });

        } else {
          // Repository Scan
          if (currentRepoSubmode === 'upload') {
            if (!selectedZipFile) throw new Error("Please select or drop a .zip archive first.");
            setProgress('40%', `<i class="fa-solid fa-cloud-arrow-up fa-fade"></i> Uploading &amp; extracting repository archive...`);

            const formData = new FormData();
            formData.append('file', selectedZipFile);
            formData.append('fail_on_severity', failSeverity);
            formData.append('max_allowed_pes', maxPes);

            response = await fetch('/api/scan/upload', {
              method: 'POST',
              headers: getAuthHeaders(),
              body: formData
            });
          } else {
            const gitUrlEl = document.getElementById('gitRepoUrl');
            const url = gitUrlEl ? gitUrlEl.value.trim() : '';
            const gitBranchEl = document.getElementById('gitBranch');
            const branch = gitBranchEl ? (gitBranchEl.value.trim() || null) : null;
            if (!url) throw new Error("Please enter a Git repository URL (e.g. https://github.com/octocat/Hello-World) or switch to ZIP Upload.");

            const profileMatch = url.match(/^(?:https?:\/\/)?(?:www\.)?(github\.com|gitlab\.com|bitbucket\.org)\/([^/?#]+)\/?(?:[?#].*)?$/i);
            if (profileMatch) {
              const host = profileMatch[1].toLowerCase();
              const provider = host.includes('github') ? 'GitHub' : (host.includes('gitlab') ? 'GitLab' : 'Bitbucket');
              const username = profileMatch[2].replace(/\.git$/i, '');
              throw new Error(`'${url}' is a ${provider} profile, not a repository. Please enter a full repository URL like https://${host}/${username}/<repo-name> (or ${username}/<repo-name>).`);
            }

            setProgress('40%', `<i class="fa-brands fa-git-alt fa-fade"></i> Shallow cloning remote Git repository...`);

            const isLocalSample = url === './sample_vulnerable_repo' || url === 'sample_vulnerable_repo';
            response = await fetch('/api/scan', {
              method: 'POST',
              headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
              body: JSON.stringify({
                target: url,
                repo_url: isLocalSample ? null : url,
                branch: isLocalSample ? null : branch,
                target_type: 'repository',
                fail_on_severity: failSeverity,
                max_allowed_pes: maxPes
              })
            });
          }
        }

        setProgress('85%', `<i class="fa-solid fa-shield-halved fa-fade"></i> Computing exposure score and risk grades...`);

        if (!response.ok) {
          if (response.status === 429) {
            fetchQuota();
            openAuthModal('signup');
          }
          const errorMsg = await extractErrorMessage(response, "Scan request failed");
          throw new Error(errorMsg);
        }

        const data = await response.json();
        if (progressBar) progressBar.style.width = '100%';
        currentScanData = data;
        renderResults(data);
        const scanWarnings = (data.metadata && Array.isArray(data.metadata.warnings)) ? data.metadata.warnings : [];
        const isBlankScan = Boolean(
          (data.metadata && data.metadata.is_blank_repo) ||
          (data.target_type === 'repository' && data.summary && data.summary.scanned_files_count === 0)
        );
        if (isBlankScan || scanWarnings.length > 0) {
          showToast(scanWarnings[0] || "Warning: This repository is blank (no scannable files found).", "warning");
        } else {
          showToast("Exposure audit completed successfully!", "success");
        }
        fetchQuota();
        fetchOverviewStats();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = defaultBtnHtml;
        }
        if (progressBox) {
          setTimeout(() => { progressBox.classList.add('hidden'); }, 1000);
        }
      }
    }

    // Render Results
    function renderResults(data) {
      const activeContainer = document.getElementById(`domainResults-${data.target_type || currentAssetCategory}`);
      const resSec = document.getElementById('resultsSection');
      if (activeContainer && resSec) {
        activeContainer.appendChild(resSec);
      }
      resSec.classList.remove('hidden');
      resSec.scrollIntoView({ behavior: 'smooth' });
      const s = data.summary;

      // Meta header & Badges
      document.getElementById('resRepoName').innerText = data.repo_name;
      document.getElementById('resTargetPath').innerText = data.target_path || data.repo_url;

      const typeBadge = document.getElementById('resTargetTypeBadge');
      typeBadge.innerText = (data.target_type || 'repository').toUpperCase();

      const sourceBadge = document.getElementById('resSourceBadge');
      sourceBadge.innerText = (data.source_type || 'local').toUpperCase();

      // Icon update
      const iconBox = document.getElementById('resAssetIcon');
      if (data.target_type === 'website') {
        iconBox.innerHTML = `<i class="fa-solid fa-globe text-sky-400"></i>`;
      } else if (data.target_type === 'database') {
        iconBox.innerHTML = `<i class="fa-solid fa-database text-emerald-400"></i>`;
      } else {
        iconBox.innerHTML = `<i class="fa-solid fa-code-branch text-indigo-400"></i>`;
      }

      // Telemetry Box & Blank Repository Warning
      const telemBox = document.getElementById('resTelemetryBox');
      telemBox.innerHTML = '';
      if (data.target_type === 'website' && data.metadata) {
        const m = data.metadata;
        const sslDays = m.ssl && m.ssl.days_remaining !== undefined ? `${m.ssl.days_remaining}d SSL` : 'SSL';
        telemBox.innerHTML = `
          <span>Status: <b class="text-emerald-400">${m.status_code || 200}</b></span> &bull;
          <span>${m.response_time_ms ? m.response_time_ms + 'ms' : '-'}</span> &bull;
          <span class="${m.ssl && m.ssl.days_remaining < 15 ? 'text-rose-400' : 'text-slate-300'}">${sslDays}</span>
        `;
        telemBox.classList.remove('hidden');
      } else if (data.target_type === 'database' && data.metadata) {
        const m = data.metadata;
        telemBox.innerHTML = `
          <span>Engine: <b class="text-indigo-400">${(m.engine || 'DB').toUpperCase()}</b></span> &bull;
          <span>Port: <b class="${m.port_accessible ? 'text-rose-400' : 'text-emerald-400'}">${m.port_accessible ? 'OPEN' : 'FILTERED'}</b></span> &bull;
          <span>Auth: <b class="${m.auth_enforced ? 'text-emerald-400' : 'text-rose-400'}">${m.auth_enforced ? 'ENFORCED' : 'NONE'}</b></span>
        `;
        telemBox.classList.remove('hidden');
      } else {
        telemBox.classList.add('hidden');
      }

      const warnings = (data.metadata && Array.isArray(data.metadata.warnings)) ? data.metadata.warnings : [];
      const isBlankRepo = Boolean(
        (data.metadata && data.metadata.is_blank_repo) ||
        (data.target_type === 'repository' && s && s.scanned_files_count === 0)
      );
      const blankWarnBox = document.getElementById('resBlankRepoWarning');
      const blankWarnText = document.getElementById('resBlankRepoWarningText');
      if (blankWarnBox) {
        if (isBlankRepo || warnings.length > 0) {
          if (blankWarnText) {
            blankWarnText.textContent = warnings[0] || "This repository appears to be blank (0 scannable files found). Push source code or CI/CD workflows before relying on this audit.";
          }
          blankWarnBox.classList.remove('hidden');
        } else {
          blankWarnBox.classList.add('hidden');
        }
      }

      // Metrics - Dynamic score and grade coloring
      const pesEl = document.getElementById('pesScore');
      const gradeBadge = document.getElementById('riskGradeBadge');
      const pes = s.pipeline_exposure_score;

      let scoreColorClass = 'text-rose-500';
      let gradeBadgeClass = 'bg-rose-500/10 text-rose-400 border border-rose-500/30';

      if (isBlankRepo && s.total_findings === 0) {
        scoreColorClass = 'text-amber-400';
        gradeBadgeClass = 'bg-amber-500/10 text-amber-400 border border-amber-500/30';
      } else if (pes <= 15) {
        scoreColorClass = 'text-emerald-400';
        gradeBadgeClass = 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30';
      } else if (pes <= 35) {
        scoreColorClass = 'text-sky-400';
        gradeBadgeClass = 'bg-sky-500/10 text-sky-400 border border-sky-500/30';
      } else if (pes <= 60) {
        scoreColorClass = 'text-amber-400';
        gradeBadgeClass = 'bg-amber-500/10 text-amber-400 border border-amber-500/30';
      } else if (pes <= 80) {
        scoreColorClass = 'text-orange-400';
        gradeBadgeClass = 'bg-orange-500/10 text-orange-400 border border-orange-500/30';
      }

      if (pesEl) {
        pesEl.innerText = pes;
        pesEl.className = `text-4xl font-black font-mono tracking-tight ${scoreColorClass}`;
      }
      if (gradeBadge) {
        gradeBadge.innerText = s.risk_grade;
        gradeBadge.className = `text-xs font-black px-2.5 py-1 rounded-lg ${gradeBadgeClass}`;
      }

      document.getElementById('totalFindings').innerText = s.total_findings;
      document.getElementById('critCount').innerText = s.critical_count;
      document.getElementById('highCount').innerText = s.high_count;
      document.getElementById('scanStats').innerText = `Audited in ${s.scan_duration_seconds}s`;

      const policyElem = document.getElementById('policyStatus');
      const policySubtext = document.getElementById('policySubtext');
      if (s.policy_passed && isBlankRepo) {
        policyElem.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> WARNING`;
        policyElem.className = "text-2xl font-black my-3 text-amber-400 tracking-tight flex items-center gap-2";
        if (policySubtext) {
          const reason = (s.policy_reasons && s.policy_reasons.length > 0)
            ? s.policy_reasons[0]
            : "Warning: Blank repository (0 scannable files found)";
          policySubtext.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-amber-400"></i> <span class="text-amber-300 font-medium truncate" title="${escapeHtml(reason)}">${escapeHtml(reason)}</span>`;
        }
      } else if (s.policy_passed) {
        policyElem.innerHTML = `<i class="fa-solid fa-circle-check"></i> PASSED`;
        policyElem.className = "text-2xl font-black my-3 text-emerald-400 tracking-tight flex items-center gap-2";
        if (policySubtext) {
          const reason = (s.policy_reasons && s.policy_reasons.length > 0)
            ? s.policy_reasons[0]
            : "Passed: Meets security quality thresholds";
          policySubtext.innerHTML = `<i class="fa-solid fa-circle-check text-emerald-400"></i> <span class="truncate" title="${escapeHtml(reason)}">${escapeHtml(reason)}</span>`;
        }
      } else {
        policyElem.innerHTML = `<i class="fa-solid fa-circle-xmark"></i> BLOCKED`;
        policyElem.className = "text-2xl font-black my-3 text-rose-500 tracking-tight flex items-center gap-2";
        if (policySubtext) {
          const reason = (s.policy_reasons && s.policy_reasons.length > 0)
            ? s.policy_reasons.join(" • ")
            : "Blocked: Security policy threshold exceeded";
          policySubtext.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-rose-400"></i> <span class="text-rose-300 font-medium truncate" title="${escapeHtml(reason)}">${escapeHtml(reason)}</span>`;
        }
      }

      document.getElementById('findingsTabCount').innerText = data.findings.length;
      document.getElementById('sbomTabCount').innerText = (data.sbom_components || []).length;

      renderCharts(s, data.findings);
      renderFindingsTable(data.findings, isBlankRepo);
      renderSbomTable(data.sbom_components || []);

      // Advanced Tri-Vector Differentiators
      renderAttackGraph(data.attack_graph, data.toxic_combinations);
      renderToxicCombinations(data.toxic_combinations || []);
      renderAutoDiscovery(data.auto_discovery);
    }

    // Render Charts
    function renderCharts(summary, findings) {
      if (severityChartInst) severityChartInst.destroy();
      if (categoryChartInst) categoryChartInst.destroy();

      const ctx1 = document.getElementById('severityChart').getContext('2d');
      severityChartInst = new Chart(ctx1, {
        type: 'doughnut',
        data: {
          labels: ['Critical', 'High', 'Medium', 'Low'],
          datasets: [{
            data: [summary.critical_count, summary.high_count, summary.medium_count, summary.low_count],
            backgroundColor: ['#f43f5e', '#fb923c', '#facc15', '#38bdf8'],
            borderColor: '#0c1021',
            borderWidth: 3
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', font: { family: 'Plus Jakarta Sans', size: 11 } } } },
          cutout: '70%'
        }
      });

      const categories = {};
      findings.forEach(f => { categories[f.category] = (categories[f.category] || 0) + 1; });
      const ctx2 = document.getElementById('categoryChart').getContext('2d');
      categoryChartInst = new Chart(ctx2, {
        type: 'bar',
        data: {
          labels: Object.keys(categories),
          datasets: [{
            label: 'Detected Exposures',
            data: Object.values(categories),
            backgroundColor: '#6366f1',
            borderRadius: 6
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { ticks: { color: '#94a3b8', font: { family: 'Plus Jakarta Sans', size: 10 } }, grid: { display: false } },
            y: { ticks: { color: '#94a3b8', stepSize: 1 }, grid: { color: 'rgba(255,255,255,0.05)' } }
          },
          plugins: { legend: { display: false } }
        }
      });
    }

    // Render Findings Table
    function renderFindingsTable(findings, isBlankRepo = false) {
      const tbody = document.getElementById('findingsTable');
      tbody.innerHTML = '';

      if (!findings || findings.length === 0) {
        if (isBlankRepo) {
          tbody.innerHTML = `<tr><td colspan="4" class="px-5 py-12 text-center text-amber-300 font-medium"><i class="fa-solid fa-triangle-exclamation text-amber-400 mr-1.5"></i> Blank repository warning: No scannable files were found in this repository, so no security checks could run.</td></tr>`;
          return;
        }
        tbody.innerHTML = `<tr><td colspan="4" class="px-5 py-12 text-center text-slate-500 font-medium">✨ Zero security exposures detected in this asset!</td></tr>`;
        return;
      }

      findings.forEach(f => {
        let badgeStyle = "bg-rose-500/10 text-rose-400 border-rose-500/30";
        if (f.severity === "HIGH") badgeStyle = "bg-orange-500/10 text-orange-400 border-orange-500/30";
        if (f.severity === "MEDIUM") badgeStyle = "bg-yellow-500/10 text-yellow-400 border-yellow-500/30";
        if (f.severity === "LOW") badgeStyle = "bg-sky-500/10 text-sky-400 border-sky-500/30";

        const tr = document.createElement('tr');
        tr.className = "hover:bg-surface-850/50 transition-colors";
        tr.innerHTML = `
          <td class="px-4 py-3.5 align-top">
            <span class="px-2.5 py-1 text-[11px] font-bold rounded-lg border font-mono ${badgeStyle}">${escapeHtml(f.severity)}</span>
          </td>
          <td class="px-4 py-3.5 align-top text-xs text-slate-400 font-medium whitespace-nowrap">
            ${escapeHtml(f.category)}
          </td>
          <td class="px-4 py-3.5 align-top">
            <div class="font-bold text-white text-sm tracking-tight">${escapeHtml(f.title)}</div>
            <div class="text-xs text-slate-400 mt-1 flex items-center gap-1.5 font-mono">
              <i class="fa-regular fa-compass text-indigo-400"></i> ${escapeHtml(f.file_path)}${f.line_number ? ` : Line ${escapeHtml(f.line_number)}` : ''}
            </div>
            ${f.snippet ? `<pre class="mt-2 p-2 bg-surface-950 rounded-lg text-xs text-rose-300 font-mono overflow-x-auto border border-slate-800/80">${escapeHtml(f.snippet)}</pre>` : ''}
          </td>
          <td class="px-4 py-3.5 align-top text-xs text-indigo-300">
            <div class="p-2.5 bg-indigo-950/20 border border-indigo-500/20 rounded-xl space-y-1.5">
              <div class="font-semibold text-slate-200 flex items-center gap-1.5">
                <i class="fa-solid fa-wrench text-indigo-400"></i> Remediation Advice:
              </div>
              <p class="text-indigo-200 text-xs">${escapeHtml(f.remediation_advice)}</p>
              <div class="pt-1.5 flex flex-wrap items-center gap-2">
                <button data-sc-fn="openAIFixModal" data-sc-a0="${escapeHtml(f.id)}" class="px-2.5 py-1 bg-gradient-to-r from-indigo-600 to-purple-600 hover:from-indigo-500 hover:to-purple-500 text-white rounded-lg text-[11px] font-bold shadow transition flex items-center gap-1 cursor-pointer">
                  <i class="fa-solid fa-wand-magic-sparkles text-amber-300"></i> ✨ AI Fix &amp; PR
                </button>
                ${f.fix_patch ? `
                  <button data-sc-fn="copyPatch" data-sc-a0="${escapeHtml(f.fix_patch)}" class="px-2.5 py-1 bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-200 rounded-lg text-[11px] font-mono border border-indigo-500/30 transition flex items-center gap-1 cursor-pointer">
                    <i class="fa-regular fa-copy"></i> Copy Patch
                  </button>
                ` : ''}
              </div>
            </div>
          </td>
        `;
        tbody.appendChild(tr);
      });
    }

    // Render SBOM Table
    function renderSbomTable(components) {
      const tbody = document.getElementById('sbomTable');
      tbody.innerHTML = '';

      if (!components || components.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="px-5 py-8 text-center text-slate-500">No package manifests relevant to this asset.</td></tr>`;
        return;
      }

      components.forEach(c => {
        const tr = document.createElement('tr');
        tr.className = "hover:bg-surface-850/50 transition-colors";
        tr.innerHTML = `
          <td class="px-4 py-3 font-semibold text-white">${escapeHtml(c.name)}</td>
          <td class="px-4 py-3 font-mono text-xs text-indigo-400 font-semibold">${escapeHtml(c.version)}</td>
          <td class="px-4 py-3 font-mono text-xs text-slate-400 truncate max-w-xs">${escapeHtml(c.purl || '-')}</td>
          <td class="px-4 py-3 font-mono text-xs text-slate-500">${escapeHtml(c.file)}</td>
        `;
        tbody.appendChild(tr);
      });
    }

    function filterFindings() {
      if (!currentScanData || !currentScanData.findings) return;
      const query = document.getElementById('findingsSearch').value.toLowerCase();
      const sev = document.getElementById('severityFilter').value;

      const filtered = currentScanData.findings.filter(f => {
        const matchesSev = sev === 'ALL' || f.severity === sev;
        const matchesQuery = !query ||
          f.title.toLowerCase().includes(query) ||
          f.description.toLowerCase().includes(query) ||
          f.file_path.toLowerCase().includes(query) ||
          (f.snippet && f.snippet.toLowerCase().includes(query));
        return matchesSev && matchesQuery;
      });

      renderFindingsTable(filtered);
    }

    function switchResultTab(tab) {
      const isFindings = tab === 'findings';
      document.getElementById('view-findings').classList.toggle('hidden', !isFindings);
      document.getElementById('view-sbom').classList.toggle('hidden', isFindings);
      document.getElementById('findingsFilterBar').classList.toggle('hidden', !isFindings);

      document.getElementById('resTab-findings').className = isFindings
        ? "px-3.5 py-1.5 rounded-lg text-xs font-bold bg-indigo-600 text-white shadow-sm flex items-center gap-1.5"
        : "px-3.5 py-1.5 rounded-lg text-xs font-bold bg-surface-850 hover:bg-surface-800 text-slate-400 hover:text-slate-200 flex items-center gap-1.5";

      document.getElementById('resTab-sbom').className = !isFindings
        ? "px-3.5 py-1.5 rounded-lg text-xs font-bold bg-indigo-600 text-white shadow-sm flex items-center gap-1.5"
        : "px-3.5 py-1.5 rounded-lg text-xs font-bold bg-surface-850 hover:bg-surface-800 text-slate-400 hover:text-slate-200 flex items-center gap-1.5";
    }

    // Scan History
    async function fetchAndRenderScanHistory({ tbodyId, filterId }) {
      const tbody = document.getElementById(tbodyId);
      if (!tbody) return;
      const filterEl = document.getElementById(filterId);
      const filterType = filterEl ? filterEl.value : '';
      tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-slate-500"><i class="fa-solid fa-spinner fa-spin mr-2"></i> Fetching records...</td></tr>`;

      try {
        const url = filterType ? `/api/scans?limit=50&target_type=${filterType}` : `/api/scans?limit=50`;
        const res = await fetch(url, { headers: getAuthHeaders() });
        const list = await res.json();

        if (!list || list.length === 0) {
          tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-slate-500">No scan history recorded yet for this asset type.</td></tr>`;
          return;
        }

        tbody.innerHTML = '';
        list.forEach(item => {
          const dateStr = new Date(item.timestamp).toLocaleString();
          let domainBadge = `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-500/10 text-indigo-300 border border-indigo-500/30 font-mono">💻 Code / CI-CD</span>`;
          if (item.target_type === 'website') {
            domainBadge = `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-sky-500/10 text-sky-300 border border-sky-500/30 font-mono">🌐 Web & API</span>`;
          } else if (item.target_type === 'database') {
            domainBadge = `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 font-mono">🗄️ Database</span>`;
          }
          const tr = document.createElement('tr');
          tr.className = "hover:bg-surface-850/50 transition-colors";
          tr.innerHTML = `
            <td class="px-5 py-3.5">
              <div class="font-bold text-white">${escapeHtml(item.repo_name)}</div>
              <div class="text-xs text-slate-500 font-mono truncate max-w-xs">${escapeHtml(item.target_path)}</div>
            </td>
            <td class="px-5 py-3.5">${domainBadge}</td>
            <td class="px-5 py-3.5 font-mono text-xs text-slate-400 uppercase">${escapeHtml(item.source_type)}</td>
            <td class="px-5 py-3.5 text-xs text-slate-400 font-mono">${escapeHtml(dateStr)}</td>
            <td class="px-5 py-3.5 font-mono font-bold ${item.pipeline_exposure_score > 50 ? 'text-rose-400' : 'text-emerald-400'}">${escapeHtml(item.pipeline_exposure_score)}</td>
            <td class="px-5 py-3.5 text-xs font-bold">${escapeHtml(item.risk_grade)}</td>
            <td class="px-5 py-3.5">
              <span class="px-2 py-0.5 text-[10px] font-bold rounded ${item.policy_passed ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30' : 'bg-rose-500/10 text-rose-400 border border-rose-500/30'}">
                ${item.policy_passed ? 'PASSED' : 'BLOCKED'}
              </span>
            </td>
            <td class="px-5 py-3.5 text-right space-x-2">
              <button data-sc-fn="goHref" data-sc-a0="/api/scans/${escapeHtml(item.scan_id)}/export?format=pdf" class="px-2.5 py-1 bg-rose-600/20 hover:bg-rose-600/40 text-rose-300 rounded text-xs font-semibold transition" title="Download PDF Audit Report">
                <i class="fa-solid fa-file-pdf mr-1"></i> PDF
              </button>
              <button data-sc-fn="loadAndDisplayScan" data-sc-a0="${escapeHtml(item.scan_id)}" class="px-2.5 py-1 bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 rounded text-xs font-semibold transition">
                View
              </button>
              <button data-sc-fn="deleteScanRecord" data-sc-a0="${escapeHtml(item.scan_id)}" class="px-2 py-1 text-slate-500 hover:text-rose-400 transition text-xs" title="Delete record">
                <i class="fa-solid fa-trash-can"></i>
              </button>
            </td>
          `;
          tbody.appendChild(tr);
        });
      } catch (err) {
        tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-rose-400 font-medium">Failed to load history: ${escapeHtml(err.message)}</td></tr>`;
      }
    }

    async function loadScanHistory() {
      return loadUserScanHistory();
    }

    async function loadUserScanHistory() {
      return fetchAndRenderScanHistory({ tbodyId: 'userHistoryTableBody', filterId: 'userHistoryFilterType' });
    }

    async function loadAndDisplayScan(scanId) {
      try {
        const res = await fetch(`/api/scans/${scanId}`, { headers: getAuthHeaders() });
        if (!res.ok) throw new Error("Scan report not found.");
        const data = await res.json();
        currentScanData = data;
        const targetTab = data.target_type === 'website'
          ? 'domain2'
          : (data.target_type === 'database' ? 'domain3' : 'domain1');
        switchNavTab(targetTab);
        renderResults(data);
        showToast(`Loaded report for ${data.repo_name}`, "info");
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    async function deleteScanRecord(scanId) {
      if (!confirm("Delete this scan record from history?")) return;
      try {
        const res = await fetch(`/api/scans/${scanId}`, { method: 'DELETE', headers: getAuthHeaders() });
        if (res.ok) {
          showToast("Scan record deleted", "success");
          loadScanHistory();
          loadUserScanHistory();
          fetchOverviewStats();
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    // Schedules Management
    async function loadSchedules() {
      const tbody = document.getElementById('schedulesTableBody');
      if (!currentUser) {
        tbody.innerHTML = `<tr><td colspan="7" class="px-5 py-8 text-center text-slate-500"><i class="fa-solid fa-lock text-indigo-400 mr-2"></i> Continuous schedules are locked for guest sessions. Please sign in or register to view and configure recurring background monitors.</td></tr>`;
        return;
      }
      tbody.innerHTML = `<tr><td colspan="7" class="px-5 py-6 text-center text-slate-500"><i class="fa-solid fa-spinner fa-spin mr-2"></i> Loading schedules...</td></tr>`;

      try {
        const res = await fetch('/api/schedules', { headers: getAuthHeaders() });
        if (res.status === 401) {
          tbody.innerHTML = `<tr><td colspan="7" class="px-5 py-8 text-center text-slate-500"><i class="fa-solid fa-lock text-indigo-400 mr-2"></i> Continuous schedules require an active account. Please sign in.</td></tr>`;
          return;
        }
        const list = await res.json();

        if (!list || list.length === 0) {
          tbody.innerHTML = `<tr><td colspan="7" class="px-5 py-8 text-center text-slate-500">No continuous schedules configured yet.</td></tr>`;
          return;
        }

        tbody.innerHTML = '';
        list.forEach(s => {
          let schedDomainBadge = `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-500/10 text-indigo-300 border border-indigo-500/30 font-mono">💻 Code / CI-CD</span>`;
          if (s.target_type === 'website') {
            schedDomainBadge = `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-sky-500/10 text-sky-300 border border-sky-500/30 font-mono">🌐 Web & API</span>`;
          } else if (s.target_type === 'database') {
            schedDomainBadge = `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 font-mono">🗄️ Database</span>`;
          }
          const tr = document.createElement('tr');
          tr.className = "hover:bg-surface-850/50 transition-colors";
          tr.innerHTML = `
            <td class="px-5 py-3.5 font-bold text-white font-mono text-xs">${escapeHtml(s.target)}</td>
            <td class="px-5 py-3.5">${schedDomainBadge}</td>
            <td class="px-5 py-3.5 text-xs text-slate-300 font-semibold font-mono">Every ${escapeHtml(s.interval_minutes)}m</td>
            <td class="px-5 py-3.5 text-xs text-slate-400 font-mono">${s.last_run_at ? escapeHtml(new Date(s.last_run_at).toLocaleTimeString()) : 'Pending'}</td>
            <td class="px-5 py-3.5 text-xs font-mono font-bold ${s.last_pes !== null && s.last_pes > 50 ? 'text-rose-400' : 'text-emerald-400'}">${s.last_pes !== null ? escapeHtml(s.last_pes) : '-'}</td>
            <td class="px-5 py-3.5">
              <span class="px-2 py-0.5 text-[10px] font-bold rounded ${s.last_status === 'PASSED' ? 'bg-emerald-500/10 text-emerald-400' : 'bg-rose-500/10 text-rose-400'}">
                ${escapeHtml(s.last_status || 'SCHEDULED')}
              </span>
            </td>
            <td class="px-5 py-3.5 text-right space-x-2">
              <button data-sc-fn="triggerScheduleNow" data-sc-a0="${escapeHtml(s.id)}" class="px-2.5 py-1 bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 rounded text-xs font-semibold transition" title="Run now">
                <i class="fa-solid fa-play mr-1"></i> Run
              </button>
              <button data-sc-fn="deleteScheduleRecord" data-sc-a0="${escapeHtml(s.id)}" class="px-2 py-1 text-slate-500 hover:text-rose-400 transition text-xs" title="Delete">
                <i class="fa-solid fa-trash-can"></i>
              </button>
            </td>
          `;
          tbody.appendChild(tr);
        });
      } catch (err) {
        tbody.innerHTML = `<tr><td colspan="7" class="px-5 py-6 text-center text-rose-400">Failed to load schedules: ${escapeHtml(err.message)}</td></tr>`;
      }
    }

    async function createNewSchedule() {
      if (!currentUser) {
        showToast("Authentication required to configure continuous background schedules. Please sign in.", "error");
        openAuthModal('signup');
        return;
      }
      const target = document.getElementById('schedTargetInput').value.trim();
      const targetType = document.getElementById('schedAssetTypeInput').value;
      const interval = parseInt(document.getElementById('schedIntervalInput').value) || 60;

      if (!target) {
        showToast("Please enter a target URL, path, or database URI", "error");
        return;
      }

      try {
        const res = await fetch('/api/schedules', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            target: target,
            target_type: targetType,
            interval_minutes: interval
          })
        });
        if (res.ok) {
          showToast("Automated schedule created successfully!", "success");
          document.getElementById('schedTargetInput').value = '';
          loadSchedules();
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    async function triggerScheduleNow(id) {
      try {
        showToast("Triggering scheduled audit job...", "info");
        const res = await fetch(`/api/schedules/${id}/run`, { method: 'POST', headers: getAuthHeaders() });
        if (res.ok) {
          showToast("Scheduled job executed!", "success");
          loadSchedules();
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    async function deleteScheduleRecord(id) {
      if (!confirm("Remove this scheduled audit?")) return;
      try {
        const res = await fetch(`/api/schedules/${id}`, { method: 'DELETE', headers: getAuthHeaders() });
        if (res.ok) {
          showToast("Schedule removed", "success");
          loadSchedules();
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    function createScheduleFromCurrent() {
      if (!currentScanData) return;
      switchNavTab('schedules');
      document.getElementById('schedTargetInput').value = currentScanData.target_path || currentScanData.repo_url;
      document.getElementById('schedAssetTypeInput').value = currentScanData.target_type || 'repository';
      showToast("Pre-filled target into scheduler", "info");
    }

    // Exporters
    async function downloadAuthenticatedFile(url, fallbackName = 'shieldci_report') {
      try {
        const res = await fetch(url, { headers: getAuthHeaders() });
        if (!res.ok) {
          let errDetail = `Download failed (HTTP ${res.status})`;
          try {
            const errJson = await res.json();
            if (errJson && errJson.detail) errDetail = errJson.detail;
          } catch (_) {}
          showToast(errDetail, "error");
          return;
        }
        const blob = await res.blob();
        const disp = res.headers.get('Content-Disposition') || '';
        const fnMatch = disp.match(/filename="?([^";\n]+)"?/i);
        const filename = fnMatch ? fnMatch[1] : fallbackName;
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = objUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 1500);
      } catch (err) {
        showToast(`Download error: ${err.message}`, "error");
      }
    }

    function exportCurrentScan(format) {
      if (!currentScanData) {
        showToast("No active scan to export", "error");
        return;
      }
      downloadAuthenticatedFile(`/api/scans/${currentScanData.scan_id}/export?format=${format}`, `shieldci_report.${format}`);
      showToast(`Downloading ${format.toUpperCase()} report...`, "success");
      toggleDropdown('exportMenu');
    }

    // Utilities
    function toggleDropdown(id) {
      document.getElementById(id).classList.toggle('hidden');
    }
    function copyCode(id) {
      const text = document.getElementById(id).innerText;
      navigator.clipboard.writeText(text);
      showToast("Copied snippet to clipboard!", "success");
    }
    function copyPatch(patch) {
      navigator.clipboard.writeText(patch);
      showToast("Copied patch to clipboard!", "success");
    }
    function escapeHtml(str) {
      if (str === null || str === undefined) return '';
      return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    }
    function formatApiError(data, defaultMsg = "An unexpected error occurred.") {
      if (!data) return defaultMsg;
      if (typeof data === "string") return data;
      if (data.detail) {
        if (typeof data.detail === "string") return data.detail;
        if (Array.isArray(data.detail)) {
          return data.detail.map(item => {
            if (typeof item === 'string') return item;
            const loc = Array.isArray(item.loc) ? item.loc.filter(x => x !== 'body').join('.') : '';
            const msg = item.msg || item.message || JSON.stringify(item);
            return loc ? `${loc}: ${msg}` : msg;
          }).join("; ");
        }
        if (typeof data.detail === "object") {
          return data.detail.msg || data.detail.message || JSON.stringify(data.detail);
        }
      }
      if (data.message && typeof data.message === "string") return data.message;
      if (data.error && typeof data.error === "string") return data.error;
      return defaultMsg;
    }
    function showToast(msg, type = "info") {
      const container = document.getElementById('toastContainer');
      const toast = document.createElement('div');

      let border = "border-indigo-500/40 bg-surface-900";
      let icon = '<i class="fa-solid fa-circle-info text-indigo-400"></i>';
      if (type === 'success') { border = "border-emerald-500/40 bg-surface-900"; icon = '<i class="fa-solid fa-circle-check text-emerald-400"></i>'; }
      if (type === 'warning') { border = "border-amber-500/40 bg-surface-900"; icon = '<i class="fa-solid fa-triangle-exclamation text-amber-400"></i>'; }
      if (type === 'error') { border = "border-rose-500/40 bg-surface-900"; icon = '<i class="fa-solid fa-circle-exclamation text-rose-400"></i>'; }

      toast.className = `p-3.5 rounded-xl border text-xs font-semibold text-slate-100 flex items-center gap-2.5 shadow-2xl backdrop-blur transition-all transform duration-300 translate-y-2 pointer-events-auto ${border}`;
      toast.innerHTML = icon + ' <span>' + escapeHtml(String(msg || '')) + '</span>';
      container.appendChild(toast);

      setTimeout(() => { toast.classList.remove('translate-y-2'); }, 10);
      setTimeout(() => {
        toast.classList.add('opacity-0', 'translate-y-2');
        setTimeout(() => toast.remove(), 300);
      }, 4000);
    }

    window.addEventListener('click', function (e) {
      if (!e.target.closest('.dropdown')) {
        const menu = document.getElementById('exportMenu');
        if (menu && !menu.classList.contains('hidden')) menu.classList.add('hidden');
      }
    });

    // ==============================================================
    // CORE DIFFERENTIATOR 1: ATTACK PATH GRAPH VISUALIZER & SIMULATOR
    // ==============================================================
    let activeAttackNodes = {};
    let currentGraphData = null;
    let currentActiveNodeId = null;
    let activeSimulationSteps = [];
    let currentSimStepIdx = -1;
    let simIntervalTimer = null;

    function renderAttackGraph(graph, toxicCombos) {
      const svg = document.getElementById('attackGraphSvg');
      const placeholder = document.getElementById('graphEmptyPlaceholder');
      const badge = document.getElementById('exploitabilityIndexBadge');
      activeAttackNodes = {};
      currentGraphData = graph;
      resetAttackSimulation();

      if (!graph || !graph.nodes || graph.nodes.length === 0) {
        svg.innerHTML = '';
        placeholder.classList.remove('hidden');
        badge.innerText = '0% (Safe)';
        badge.className = 'font-mono font-bold text-emerald-400';
        renderBlastRadius(null);
        return;
      }

      placeholder.classList.add('hidden');
      const index = graph.exploitability_index || 0;
      badge.innerText = `${index}%`;
      if (index >= 70) badge.className = 'font-mono font-bold text-rose-400 animate-pulse';
      else if (index >= 40) badge.className = 'font-mono font-bold text-amber-400';
      else badge.className = 'font-mono font-bold text-emerald-400';

      graph.nodes.forEach(n => { activeAttackNodes[n.id] = n; });
      activeSimulationSteps = graph.simulation_steps || [];

      // Render Blast Radius Assessment
      renderBlastRadius(graph.blast_radius);

      // Calculate node coordinates in 1000x300 viewBox
      const width = 1000;
      const height = 300;
      svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

      // Separate actor, findings, and crown jewels
      const actorNode = graph.nodes.find(n => n.category === 'actor') || { id: 'node-actor', label: 'Threat Actor', category: 'actor', severity: 'CRITICAL', icon: 'fa-user-secret' };
      const assetNodes = graph.nodes.filter(n => n.category === 'asset' || n.category === 'exfiltration');
      const findingNodes = graph.nodes.filter(n => n.category !== 'actor' && n.category !== 'asset' && n.category !== 'exfiltration');

      const positions = {};
      positions[actorNode.id] = { x: 70, y: 150 };

      // Distribute finding nodes in center area [240 to 740]
      const fCount = findingNodes.length;
      if (fCount === 1) {
        positions[findingNodes[0].id] = { x: 480, y: 150 };
      } else if (fCount > 1) {
        const xStep = 500 / Math.max(fCount - 1, 1);
        findingNodes.forEach((fn, idx) => {
          const x = 240 + (idx * xStep);
          const y = (idx % 2 === 0) ? 95 : 205;
          positions[fn.id] = { x, y };
        });
      }

      // Crown jewels at right
      if (assetNodes.length === 1) {
        positions[assetNodes[0].id] = { x: 880, y: 150 };
      } else if (assetNodes.length >= 2) {
        positions[assetNodes[0].id] = { x: 800, y: 110 };
        positions[assetNodes[1].id] = { x: 910, y: 190 };
      }

      // Build SVG definitions (glow filters, markers)
      let svgContent = `
        <defs>
          <filter id="glowRose" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="6" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
          <filter id="glowIndigo" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="5" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
          <filter id="glowActiveSim" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="8" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
          <linearGradient id="edgeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#6366f1" stop-opacity="0.8" />
            <stop offset="100%" stop-color="#f43f5e" stop-opacity="0.9" />
          </linearGradient>
        </defs>
      `;

      // Render Edges
      graph.edges.forEach((edge, eIdx) => {
        const p1 = positions[edge.source];
        const p2 = positions[edge.target];
        if (!p1 || !p2) return;

        const pathId = `attack-path-${eIdx}`;
        const midX = (p1.x + p2.x) / 2;
        const d = `M ${p1.x} ${p1.y} C ${midX} ${p1.y}, ${midX} ${p2.y}, ${p2.x} ${p2.y}`;

        const strokeColor = edge.severity === 'CRITICAL' ? '#f43f5e' : (edge.severity === 'HIGH' ? '#fb923c' : '#818cf8');

        svgContent += `
          <g id="svg-edge-${edge.id}" class="attack-edge-group transition-all duration-300" data-src="${edge.source}" data-dst="${edge.target}">
            <path id="${pathId}" d="${d}" stroke="${strokeColor}" stroke-width="2.5" stroke-dasharray="5,4" fill="none" opacity="0.75" />
            <!-- Animated Particle along Path -->
            <circle r="4" fill="${strokeColor}" filter="url(#glowRose)">
              <animateMotion dur="${3.5 - Math.min(eIdx * 0.4, 2)}s" repeatCount="indefinite" rotate="auto">
                <mpath href="#${pathId}" />
              </animateMotion>
            </circle>
            <!-- Edge label -->
            <text x="${midX}" y="${(p1.y + p2.y) / 2 - 8}" fill="#94a3b8" font-size="9" font-family="'JetBrains Mono', monospace" text-anchor="middle" opacity="0.85">${escapeHtml(edge.label)}</text>
          </g>
        `;
      });

      // Render Nodes
      graph.nodes.forEach(node => {
        const pos = positions[node.id];
        if (!pos) return;

        const isActor = node.category === 'actor';
        const isAsset = node.category === 'asset' || node.category === 'exfiltration';
        const isCrit = node.severity === 'CRITICAL';

        let nodeFill = isActor ? '#0f172a' : (isAsset ? '#1e1b4b' : (isCrit ? '#2a0e1b' : '#17203d'));
        let nodeStroke = isActor ? '#38bdf8' : (isAsset ? '#a855f7' : (isCrit ? '#f43f5e' : '#6366f1'));

        const labelText = node.label.length > 20 ? node.label.substring(0, 18) + '..' : node.label;
        const subText = node.category.toUpperCase();

        svgContent += `
          <g id="svg-node-${node.id}" class="attack-node-group cursor-pointer group transition-all duration-300" data-sc-fn="inspectGraphNode" data-sc-a0="${escapeHtml(node.id)}" transform="translate(${pos.x}, ${pos.y})">
            <!-- Glow pulse halo -->
            <circle class="node-halo" r="26" fill="${nodeStroke}" opacity="0.15"></circle>
            <!-- Main node circle -->
            <circle class="node-circle" r="20" fill="${nodeFill}" stroke="${nodeStroke}" stroke-width="2.5" filter="url(#glowIndigo)"></circle>
            <!-- Icon/Symbol -->
            <text y="4" text-anchor="middle" fill="#f8fafc" font-size="11" font-weight="bold">${isActor ? '👤' : (isAsset ? '💎' : '⚠️')}</text>
            <!-- Node Labels -->
            <text y="36" text-anchor="middle" fill="#f1f5f9" font-size="10" font-weight="600" font-family="'Plus Jakarta Sans', sans-serif">${escapeHtml(labelText)}</text>
            <text y="48" text-anchor="middle" fill="${nodeStroke}" font-size="8" font-family="'JetBrains Mono', monospace" font-weight="bold">${subText}</text>
          </g>
        `;
      });

      svg.innerHTML = svgContent;
    }

    // ==============================================================
    // CORE DIFFERENTIATOR: BLAST RADIUS & COMPLIANCE RENDERER
    // ==============================================================
    function renderBlastRadius(blast) {
      const container = document.getElementById('blastRadiusSection');
      if (!blast && (!currentScanData || currentScanData.findings.length === 0)) {
        if (container) container.classList.add('hidden');
        return;
      }
      if (container) container.classList.remove('hidden');

      const score = blast?.score ?? (currentScanData ? Math.min(currentScanData.findings.length * 15, 95) : 0);
      const tier = blast?.risk_tier || (score >= 70 ? 'Catastrophic Risk' : (score >= 40 ? 'High Blast Radius' : 'Moderate Exposure'));
      const finRisk = blast?.financial_risk_estimate || (score >= 70 ? '$350,000 - $1,200,000+' : '$50,000 - $250,000');

      const badgeScore = document.getElementById('blastScoreBadge');
      const badgeTier = document.getElementById('blastRiskTierBadge');
      const finText = document.getElementById('blastFinancialRisk');
      if (badgeScore) badgeScore.innerText = `${score}%`;
      if (badgeTier) badgeTier.innerText = tier;
      if (finText) finText.innerText = finRisk;

      // Assets
      const assetsList = document.getElementById('blastAssetsList');
      if (assetsList) {
        const assets = blast?.compromised_assets || [currentScanData?.repo_name || "Production Target"];
        assetsList.innerHTML = assets.map(a => `<div class="truncate text-slate-300 flex items-center gap-1.5"><i class="fa-solid fa-circle-notch text-[8px] text-purple-400"></i> ${escapeHtml(a)}</div>`).join('');
      }

      // Cloud Impact
      const cloudList = document.getElementById('blastCloudImpactList');
      if (cloudList) {
        const cloud = blast?.cloud_impact || ["CI/CD Pipeline Execution", "Secret Credential Pivot"];
        cloudList.innerHTML = cloud.map(c => `<div class="truncate text-slate-300 flex items-center gap-1.5"><i class="fa-solid fa-angle-right text-[10px] text-sky-400"></i> ${escapeHtml(c)}</div>`).join('');
      }

      // Secrets & Datastores count
      const secCount = document.getElementById('blastSecretsCount');
      const dbCount = document.getElementById('blastDatastoresCount');
      if (secCount) secCount.innerText = blast?.stolen_credentials_count ?? (currentScanData?.findings.filter(f => f.category.includes('Secret')).length || 0);
      if (dbCount) dbCount.innerText = blast?.exposed_datastores_count ?? (currentScanData?.findings.filter(f => f.category.includes('Database')).length || 0);

      // Compliance
      const compList = document.getElementById('blastComplianceList');
      if (compList) {
        const violations = blast?.compliance_violations || ["SOC 2 Type II: CC6.1", "PCI-DSS v4.0: Req 8.2"];
        compList.innerHTML = violations.map(v => `<div class="truncate text-slate-300 flex items-center gap-1"><i class="fa-solid fa-triangle-exclamation text-[10px] text-amber-400"></i> ${escapeHtml(v)}</div>`).join('');
      }
    }

    // ==============================================================
    // CORE DIFFERENTIATOR: ATTACK PATH SIMULATION ENGINE
    // ==============================================================
    function toggleAttackSimulation() {
      if (simIntervalTimer) {
        // Pause
        clearInterval(simIntervalTimer);
        simIntervalTimer = null;
        document.getElementById('simPlayIcon').className = 'fa-solid fa-play text-amber-300 text-[11px]';
        document.getElementById('simPlayText').innerText = 'Resume Exploit';
      } else {
        // Start or Resume
        if (!activeSimulationSteps || activeSimulationSteps.length === 0) {
          showToast("No attack steps to simulate for this asset.", "info");
          return;
        }
        document.getElementById('simPlayIcon').className = 'fa-solid fa-pause text-amber-300 text-[11px]';
        document.getElementById('simPlayText').innerText = 'Pause Exploit';

        if (currentSimStepIdx < 0 || currentSimStepIdx >= activeSimulationSteps.length - 1) {
          currentSimStepIdx = 0;
        } else {
          currentSimStepIdx++;
        }
        playSimulationStepAnimation(currentSimStepIdx);

        simIntervalTimer = setInterval(() => {
          if (currentSimStepIdx < activeSimulationSteps.length - 1) {
            currentSimStepIdx++;
            playSimulationStepAnimation(currentSimStepIdx);
          } else {
            // Finished trajectory
            clearInterval(simIntervalTimer);
            simIntervalTimer = null;
            document.getElementById('simPlayIcon').className = 'fa-solid fa-rotate-right text-amber-300 text-[11px]';
            document.getElementById('simPlayText').innerText = 'Replay Exploit';
            showToast("Attack simulation completed! Crown jewels compromise demonstrated.", "success");
          }
        }, 2600);
      }
    }

    function nextSimulationStep() {
      if (!activeSimulationSteps || activeSimulationSteps.length === 0) return;
      if (simIntervalTimer) { clearInterval(simIntervalTimer); simIntervalTimer = null; }
      currentSimStepIdx = Math.min(currentSimStepIdx + 1, activeSimulationSteps.length - 1);
      playSimulationStepAnimation(currentSimStepIdx);
    }

    function prevSimulationStep() {
      if (!activeSimulationSteps || activeSimulationSteps.length === 0) return;
      if (simIntervalTimer) { clearInterval(simIntervalTimer); simIntervalTimer = null; }
      currentSimStepIdx = Math.max(currentSimStepIdx - 1, 0);
      playSimulationStepAnimation(currentSimStepIdx);
    }

    function jumpToSimulationStep(stepNum) {
      if (!activeSimulationSteps || activeSimulationSteps.length === 0) return;
      if (simIntervalTimer) { clearInterval(simIntervalTimer); simIntervalTimer = null; }
      currentSimStepIdx = Math.min(Math.max(stepNum - 1, 0), activeSimulationSteps.length - 1);
      playSimulationStepAnimation(currentSimStepIdx);
    }

    function resetAttackSimulation() {
      if (simIntervalTimer) { clearInterval(simIntervalTimer); simIntervalTimer = null; }
      currentSimStepIdx = -1;
      const playBtn = document.getElementById('simPlayText');
      if (playBtn) playBtn.innerText = 'Simulate Exploit';
      const playIcon = document.getElementById('simPlayIcon');
      if (playIcon) playIcon.className = 'fa-solid fa-play text-amber-300 text-[11px]';

      // Reset step pills
      for (let i = 1; i <= 5; i++) {
        const pill = document.getElementById(`stepPill-${i}`);
        if (pill) {
          pill.className = 'p-2 rounded-xl border border-slate-800 bg-surface-950 text-slate-400 flex items-center gap-2 cursor-pointer transition-all';
        }
      }

      // Reset narrative
      const stageBadge = document.getElementById('simStageBadge');
      const mitreBadge = document.getElementById('simMitreBadge');
      const narrativeText = document.getElementById('simNarrativeText');
      if (stageBadge) stageBadge.innerText = 'Kill Chain Standby';
      if (mitreBadge) mitreBadge.innerText = 'MITRE ATT&CK: Ready';
      if (narrativeText) narrativeText.innerText = 'Click "Simulate Exploit" to step through the threat actor traversal trajectory in real-time.';

      // Reset SVG node opacities
      document.querySelectorAll('.attack-node-group').forEach(el => el.setAttribute('opacity', '1'));
      document.querySelectorAll('.attack-edge-group').forEach(el => el.setAttribute('opacity', '1'));
    }

    function playSimulationStepAnimation(idx) {
      const step = activeSimulationSteps[idx];
      if (!step) return;

      // Update pills
      for (let i = 1; i <= 5; i++) {
        const pill = document.getElementById(`stepPill-${i}`);
        if (pill) {
          if (i === (idx + 1)) {
            pill.className = 'p-2 rounded-xl border border-rose-500 bg-rose-500/20 text-rose-300 font-bold flex items-center gap-2 shadow-lg shadow-rose-500/20 transition-all';
          } else if (i < (idx + 1)) {
            pill.className = 'p-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 flex items-center gap-2 transition-all';
          } else {
            pill.className = 'p-2 rounded-xl border border-slate-800 bg-surface-950 text-slate-500 flex items-center gap-2 cursor-pointer transition-all';
          }
        }
      }

      // Update Narrative Box
      const stageBadge = document.getElementById('simStageBadge');
      const mitreBadge = document.getElementById('simMitreBadge');
      const narrativeText = document.getElementById('simNarrativeText');
      if (stageBadge) stageBadge.innerText = `Phase ${step.step_number}: ${step.phase.toUpperCase()}`;
      if (mitreBadge) mitreBadge.innerText = `MITRE ATT&CK: ${step.technique_id || 'T1190'} (${step.technique_name || 'Exploit Vector'})`;
      if (narrativeText) {
        narrativeText.innerHTML = `<b>${escapeHtml(step.title)}:</b> ${escapeHtml(step.narrative)} <span class="text-rose-400 font-mono text-[11px] block mt-0.5"><i class="fa-solid fa-triangle-exclamation"></i> Impact: ${escapeHtml(step.impact)}</span>`;
      }

      // Highlight in SVG
      document.querySelectorAll('.attack-node-group').forEach(el => el.setAttribute('opacity', '0.25'));
      document.querySelectorAll('.attack-edge-group').forEach(el => el.setAttribute('opacity', '0.15'));

      const srcNode = document.getElementById(`svg-node-${step.source_node_id}`);
      const dstNode = document.getElementById(`svg-node-${step.target_node_id}`);
      if (srcNode) {
        srcNode.setAttribute('opacity', '1');
        const circle = srcNode.querySelector('.node-circle');
        if (circle) circle.setAttribute('stroke', '#fb923c');
      }
      if (dstNode) {
        dstNode.setAttribute('opacity', '1');
        const circle = dstNode.querySelector('.node-circle');
        if (circle) circle.setAttribute('stroke', '#f43f5e');
      }

      // Highlight matching edge
      document.querySelectorAll('.attack-edge-group').forEach(eg => {
        const s = eg.getAttribute('data-src');
        const d = eg.getAttribute('data-dst');
        if ((s === step.source_node_id && d === step.target_node_id) || (s === step.target_node_id && d === step.source_node_id)) {
          eg.setAttribute('opacity', '1');
          const path = eg.querySelector('path');
          if (path) {
            path.setAttribute('stroke', '#f43f5e');
            path.setAttribute('stroke-width', '4');
          }
        }
      });
    }

    function inspectGraphNode(nodeId) {
      currentActiveNodeId = nodeId;
      const node = activeAttackNodes[nodeId];
      if (!node) return;

      const panel = document.getElementById('nodeInspectorPanel');
      panel.classList.remove('hidden');

      document.getElementById('inspectorNodeTitle').innerHTML = `<i class="fa-solid fa-crosshairs text-indigo-400"></i> ${escapeHtml(node.label)} <span class="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 ml-2">${escapeHtml(node.category)} &bull; ${escapeHtml(node.severity)}</span>`;
      document.getElementById('inspectorNodeDesc').innerText = node.detail || "Correlated security node in exploit trajectory.";

      const fixAdvice = node.remediation_patch || "No immediate single-line fix; refer to full unified patch.";
      document.getElementById('inspectorFixAdvice').innerText = `Fix: ${fixAdvice.length > 70 ? fixAdvice.substring(0, 68) + '...' : fixAdvice}`;
    }

    function simulateBreachTrajectory() {
      toggleAttackSimulation();
    }

    // ==============================================================
    // CORE DIFFERENTIATOR: AI REMEDIATION & GITHUB PR CLIENT
    // ==============================================================
    let activeFixFindingId = null;
    let activeFixResponse = null;

    function isGithubRepoHint(val) {
      if (!val || typeof val !== 'string') return false;
      const trimmed = val.trim().replace(/\/+$/, '').replace(/\.git$/i, '');
      if (!trimmed) return false;
      if (trimmed.includes('github.com')) return true;
      return /^[a-zA-Z0-9_.\-]+\/[a-zA-Z0-9_.\-]+$/.test(trimmed);
    }

    function resolveDefaultGithubRepo(scanData) {
      if (!scanData) return '';
      if (isGithubRepoHint(scanData.repo_url)) return scanData.repo_url;
      if (isGithubRepoHint(scanData.target_path)) return scanData.target_path;
      if (isGithubRepoHint(scanData.repo_name)) return scanData.repo_name;
      return '';
    }

    async function openAIFixModal(findingId) {
      if (!currentScanData) return;
      activeFixFindingId = findingId;
      const finding = (currentScanData.findings || []).find(f => f.id === findingId) || currentScanData.findings[0];
      if (!finding) return;

      const modal = document.getElementById('aiFixModal');
      modal.classList.remove('hidden');

      // Populate initial values
      document.getElementById('aiFixModalTitle').innerText = finding.title;
      document.getElementById('aiFixModalSev').innerText = finding.severity;
      document.getElementById('aiFixModalFile').innerText = `${finding.file_path} ${finding.line_number ? `(Line ${finding.line_number})` : ''}`;
      document.getElementById('aiFixExplanation').innerHTML = '<i class="fa-solid fa-spinner fa-spin text-indigo-400"></i> Generating AI security refactoring and safety guarantees...';
      document.getElementById('aiFixDiffContent').innerText = 'Generating unified git diff...';
      document.getElementById('aiFixPrResult').classList.add('hidden');

      // Setup Repo and Token fields
      const repoInput = document.getElementById('aiFixPrRepo');
      const defaultRepo = resolveDefaultGithubRepo(currentScanData);
      repoInput.value = defaultRepo;
      const savedToken = sessionStorage.getItem('shieldci_github_session');
      if (savedToken) {
        document.getElementById('aiFixPrToken').value = savedToken;
        document.getElementById('aiFixSaveToken').checked = true;
      }

      // Call Backend API
      try {
        const res = await fetch('/api/remediation/ai-fix', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            scan_id: currentScanData.scan_id,
            finding_id: finding.id,
            repo_url: defaultRepo,
            github_token: savedToken || ''
          })
        });

        if (!res.ok) {
          const err = await res.json();
          throw new Error(err.detail || "Failed to generate AI fix.");
        }

        activeFixResponse = await res.json();
        document.getElementById('aiFixExplanation').innerText = activeFixResponse.explanation;
        document.getElementById('aiFixSafetyNotes').innerText = activeFixResponse.safety_notes || 'Safe for production deployment.';
        document.getElementById('aiFixTestCmd').innerText = activeFixResponse.test_command || 'git diff --check';
        document.getElementById('aiFixDiffContent').innerText = activeFixResponse.unified_patch;

      } catch (e) {
        document.getElementById('aiFixExplanation').innerText = `Error: ${e.message}`;
        document.getElementById('aiFixDiffContent').innerText = finding.fix_patch || '# Manual remediation required.';
      }
    }

    function closeAIFixModal() {
      document.getElementById('aiFixModal').classList.add('hidden');
    }

    function openAIFixFromInspector() {
      if (!currentActiveNodeId) return;
      const node = activeAttackNodes[currentActiveNodeId];
      const targetId = node?.finding_id || (currentScanData?.findings[0]?.id);
      if (targetId) openAIFixModal(targetId);
    }

    function copyAIFixPatch() {
      if (!activeFixResponse || !activeFixResponse.unified_patch) return;
      navigator.clipboard.writeText(activeFixResponse.unified_patch);
      showToast("Unified patch copied to clipboard!", "success");
    }

    async function submitAIFixGitHubPR(event) {
      if (event && event.preventDefault) event.preventDefault();
      if (!activeFixResponse) {
        showToast("No active remediation patch available to submit.", "error");
        return;
      }

      let repo = document.getElementById('aiFixPrRepo').value.trim();
      const token = document.getElementById('aiFixPrToken').value.trim();
      const saveToken = document.getElementById('aiFixSaveToken').checked;

      // Auto-fallback to scan's full GitHub repository URL if input only has the bare repo name without owner
      if (repo && !repo.includes('/') && !repo.startsWith('http')) {
        const resolvedHint = resolveDefaultGithubRepo(currentScanData);
        if (resolvedHint) {
          repo = resolvedHint;
        }
      }

      if (!repo) {
        showToast("Please enter target repository (owner/repo or GitHub URL)", "error");
        return;
      }
      if (!token) {
        showToast("GitHub Personal Access Token is required to open a PR.", "error");
        return;
      }

      if (saveToken) {
        sessionStorage.setItem('shieldci_github_session', token);
      } else {
        sessionStorage.removeItem('shieldci_github_session');
      }

      const btn = document.getElementById('btnCreateGitHubPR');
      const originalBtnHtml = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> <span>Creating Branch &amp; Pull Request...</span>';

      try {
        const res = await fetch('/api/remediation/github-pr', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            scan_id: currentScanData?.scan_id,
            finding_id: activeFixFindingId,
            repo_url: repo,
            github_token: token,
            file_path: activeFixResponse.file_path,
            remediated_content: activeFixResponse.remediated_code,
            finding_title: activeFixResponse.title
          })
        });

        const data = await res.json();
        if (data.success && data.pr_url) {
          document.getElementById('aiFixPrResult').classList.remove('hidden');
          document.getElementById('aiFixPrResultMsg').innerText = `Pull Request #${data.pr_number} created on branch ${data.branch}!`;
          document.getElementById('aiFixPrLink').href = data.pr_url;

          const auditBtn = document.getElementById('aiFixAuditBranchBtn');
          if (auditBtn) {
            auditBtn.onclick = () => {
              closeAIFixModal();
              triggerScanWithBranch(data.branch);
            };
          }
          const rescanBtn = document.getElementById('aiFixRescanMainBtn');
          if (rescanBtn) {
            rescanBtn.onclick = () => {
              closeAIFixModal();
              triggerRescanDefaultBranch();
            };
          }

          showToast(`Pull Request opened on GitHub: #${data.pr_number}`, "success");
        } else {
          showToast(data.message || "Failed to create Pull Request.", "error");
        }
      } catch (err) {
        showToast(`GitHub Error: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.innerHTML = originalBtnHtml;
      }
    }

    function triggerRescanDefaultBranch() {
      if (currentScanData && currentScanData.target_type === 'website') {
        startScan();
        return;
      }
      if (currentScanData) {
        const repoHint = currentScanData.repo_url || currentScanData.target_path || currentScanData.repo_name;
        const gitUrlEl = document.getElementById('gitRepoUrl');
        if (gitUrlEl && repoHint && (repoHint.includes('/') || repoHint.includes('http'))) {
          gitUrlEl.value = repoHint;
        }
      }
      setAssetCategory('repository');
      const gitBranchEl = document.getElementById('gitBranch');
      if (gitBranchEl) {
        gitBranchEl.value = '';
      }
      showToast('Re-auditing default main branch...', 'info');
      startScan();
    }

    function triggerScanWithBranch(branchName) {
      if (currentScanData) {
        const repoHint = currentScanData.repo_url || currentScanData.target_path || currentScanData.repo_name;
        const gitUrlEl = document.getElementById('gitRepoUrl');
        if (gitUrlEl && repoHint && (repoHint.includes('/') || repoHint.includes('http'))) {
          gitUrlEl.value = repoHint;
        }
      }
      setAssetCategory('repository');
      const gitBranchEl = document.getElementById('gitBranch');
      if (gitBranchEl) {
        gitBranchEl.value = branchName;
      }
      showToast(`Auditing PR branch '${branchName}' to verify zero exposures...`, "info");
      startScan();
    }

    function openBatchFixModal() {
      if (!currentScanData || !currentScanData.findings || currentScanData.findings.length === 0) {
        showToast("All security exposures are already resolved! Repository and website posture is Hardened (Grade A+, 0.0 PES).", "success");
        return;
      }
      const defaultRepo = resolveDefaultGithubRepo(currentScanData);
      document.getElementById('batchFixPrRepo').value = defaultRepo;
      document.getElementById('batchFixCount').innerText = `${currentScanData.findings.length} findings across repository & perimeter`;
      const savedToken = sessionStorage.getItem('shieldci_github_session');
      if (savedToken) {
        document.getElementById('batchFixPrToken').value = savedToken;
        document.getElementById('batchFixSaveToken').checked = true;
      }
      document.getElementById('batchFixPrResult').classList.add('hidden');
      document.getElementById('batchFixModal').classList.remove('hidden');
    }

    function closeBatchFixModal() {
      document.getElementById('batchFixModal').classList.add('hidden');
    }

    async function submitBatchAIFixGitHubPR(event) {
      if (event && event.preventDefault) event.preventDefault();
      if (!currentScanData || !currentScanData.findings || currentScanData.findings.length === 0) {
        showToast("No active scan findings available to remediate.", "error");
        return;
      }
      let repo = document.getElementById('batchFixPrRepo').value.trim();
      const token = document.getElementById('batchFixPrToken').value.trim();
      const saveToken = document.getElementById('batchFixSaveToken').checked;

      if (!repo) {
        showToast("Please enter target repository (owner/repo)", "error");
        return;
      }
      if (!token) {
        showToast("GitHub Personal Access Token is required to open a consolidated PR.", "error");
        return;
      }
      if (saveToken) {
        sessionStorage.setItem('shieldci_github_session', token);
      } else {
        sessionStorage.removeItem('shieldci_github_session');
      }

      const btn = document.getElementById('btnSubmitBatchPR');
      const origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> <span>Remediating All Files &amp; Opening PR...</span>';

      try {
        const res = await fetch('/api/remediation/batch-pr', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            scan_id: currentScanData.scan_id,
            repo_url: repo,
            github_token: token
          })
        });

        const data = await res.json();
        if (data.success && data.pr_url) {
          document.getElementById('batchFixPrResult').classList.remove('hidden');
          document.getElementById('batchFixPrResultMsg').innerText = `Consolidated PR #${data.pr_number} created on branch ${data.branch}!`;
          document.getElementById('batchFixPrLink').href = data.pr_url;

          const auditBtn = document.getElementById('batchFixAuditBranchBtn');
          if (auditBtn) {
            auditBtn.onclick = () => {
              closeBatchFixModal();
              triggerScanWithBranch(data.branch);
            };
          }
          const rescanBtn = document.getElementById('batchFixRescanMainBtn');
          if (rescanBtn) {
            rescanBtn.onclick = () => {
              closeBatchFixModal();
              triggerRescanDefaultBranch();
            };
          }

          showToast(`Consolidated PR opened on GitHub: #${data.pr_number}`, "success");
        } else {
          showToast(data.message || "Failed to create consolidated PR.", "error");
        }
      } catch (err) {
        showToast(`GitHub Error: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.innerHTML = origHtml;
      }
    }

    // ==============================================================
    // CORE DIFFERENTIATOR: INTERACTIVE SECURITY COPILOT
    // ==============================================================
    function toggleCopilotDrawer(initialPrompt = null) {
      const drawer = document.getElementById('securityCopilotDrawer');
      drawer.classList.toggle('hidden');
      if (!drawer.classList.contains('hidden') && initialPrompt) {
        sendCopilotPreset(initialPrompt);
      }
    }

    function openCopilotDrawer(prompt) {
      const drawer = document.getElementById('securityCopilotDrawer');
      drawer.classList.remove('hidden');
      if (prompt) sendCopilotPreset(prompt);
    }

    function sendCopilotPreset(text) {
      document.getElementById('copilotInput').value = text;
      handleCopilotSubmit(new Event('submit'));
    }

    async function handleCopilotSubmit(e) {
      if (e) e.preventDefault();
      const input = document.getElementById('copilotInput');
      const message = input.value.trim();
      if (!message) return;

      const feed = document.getElementById('copilotFeed');

      // Append User Bubble
      const userBubble = document.createElement('div');
      userBubble.className = "flex items-start justify-end gap-2";
      userBubble.innerHTML = `
        <div class="p-3 rounded-2xl bg-indigo-600 text-white text-xs max-w-[85%] font-medium">
          ${escapeHtml(message)}
        </div>
      `;
      feed.appendChild(userBubble);
      input.value = '';
      feed.scrollTop = feed.scrollHeight;

      // Loading bubble
      const loadingBubble = document.createElement('div');
      loadingBubble.className = "flex items-start gap-2 copilot-loading";
      loadingBubble.innerHTML = `
        <div class="w-6 h-6 rounded-full bg-indigo-600/30 text-indigo-300 flex items-center justify-center shrink-0 text-[10px]">
          <i class="fa-solid fa-robot text-amber-300"></i>
        </div>
        <div class="p-2.5 rounded-2xl bg-surface-900 border border-slate-800 text-xs text-slate-400">
          <i class="fa-solid fa-circle-notch fa-spin text-indigo-400"></i> Analyzing security posture...
        </div>
      `;
      feed.appendChild(loadingBubble);
      feed.scrollTop = feed.scrollHeight;

      try {
        const res = await fetch('/api/copilot/chat', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            scan_id: currentScanData?.scan_id,
            message: message
          })
        });

        loadingBubble.remove();
        if (res.ok) {
          const data = await res.json();
          const replyBubble = document.createElement('div');
          replyBubble.className = "flex items-start gap-2";

          // Basic markdown formatting for bullets, bold, and backticks
          let formattedReply = escapeHtml(data.reply)
            .replace(/\*\*(.*?)\*\*/g, '<b>$1</b>')
            .replace(/`([^`]+)`/g, '<code class="bg-surface-950 px-1 py-0.5 rounded text-indigo-300 font-mono">$1</code>')
            .replace(/\n\n/g, '<br><br>')
            .replace(/\n- /g, '<br>&bull; ');

          replyBubble.innerHTML = `
            <div class="w-6 h-6 rounded-full bg-indigo-600/30 text-indigo-300 flex items-center justify-center shrink-0 text-[10px]">
              <i class="fa-solid fa-robot text-amber-300"></i>
            </div>
            <div class="p-3 rounded-2xl bg-surface-900 border border-slate-800 text-xs text-slate-200 leading-relaxed max-w-[90%]">
              ${formattedReply}
            </div>
          `;
          feed.appendChild(replyBubble);
        } else {
          const errBubble = document.createElement('div');
          errBubble.className = "p-2 rounded bg-rose-950/40 text-rose-300 text-xs";
          errBubble.innerText = "Copilot request failed. Please check network.";
          feed.appendChild(errBubble);
        }
      } catch (err) {
        loadingBubble.remove();
        const errBubble = document.createElement('div');
        errBubble.className = "p-2 rounded bg-rose-950/40 text-rose-300 text-xs";
        errBubble.innerText = `Error: ${err.message}`;
        feed.appendChild(errBubble);
      }
      feed.scrollTop = feed.scrollHeight;
    }

    // ==============================================================
    // CORE DIFFERENTIATOR 2: TOXIC COMBINATIONS RENDERER
    // ==============================================================
    function renderToxicCombinations(toxicCombos) {
      const container = document.getElementById('toxicCombinationsContainer');
      if (!toxicCombos || toxicCombos.length === 0) {
        container.classList.add('hidden');
        container.innerHTML = '';
        return;
      }

      container.classList.remove('hidden');
      let html = `
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-bold text-white flex items-center gap-2">
            <i class="fa-solid fa-radiation text-rose-500 animate-spin" style="animation-duration: 6s;"></i>
            Correlated Toxic Combinations (${toxicCombos.length})
          </h3>
          <span class="text-xs text-rose-400 font-mono font-bold uppercase bg-rose-500/10 px-2.5 py-1 rounded-lg border border-rose-500/30">
            Compound Breach Exploit Chains
          </span>
        </div>
      `;

      toxicCombos.forEach((tc, idx) => {
        const isCrit = tc.severity === 'CRITICAL';
        const borderCls = isCrit ? 'border-rose-500/60 bg-gradient-to-r from-rose-950/40 via-surface-900 to-surface-900' : 'border-amber-500/50 bg-gradient-to-r from-amber-950/30 via-surface-900 to-surface-900';

        let stepsHtml = '';
        if (tc.exploit_chain && tc.exploit_chain.length > 0) {
          stepsHtml = `
            <div class="mt-3.5 space-y-2">
              <span class="text-[11px] uppercase tracking-wider font-semibold text-slate-400 font-mono">Kill Chain Execution Steps:</span>
              <div class="grid grid-cols-1 md:grid-cols-${Math.min(tc.exploit_chain.length, 4)} gap-2">
          `;
          tc.exploit_chain.forEach((step, sIdx) => {
            stepsHtml += `
              <div class="p-2.5 rounded-xl bg-surface-950 border border-slate-800 text-xs text-slate-300 relative flex flex-col justify-between">
                <span class="text-[10px] font-mono font-bold text-indigo-400 mb-1">STAGE ${sIdx + 1}</span>
                <span class="leading-snug">${escapeHtml(step)}</span>
              </div>
            `;
          });
          stepsHtml += `</div></div>`;
        }

        html += `
          <div class="glass-card rounded-2xl p-5 border ${borderCls} shadow-xl relative overflow-hidden space-y-3">
            <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div class="flex items-center gap-2.5">
                <span class="w-8 h-8 rounded-lg bg-rose-500/20 text-rose-400 border border-rose-500/30 flex items-center justify-center text-sm font-black">
                  ${idx + 1}
                </span>
                <h4 class="font-bold text-white text-sm">${escapeHtml(tc.title)}</h4>
              </div>
              <div class="flex items-center gap-2">
                <span class="text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30">
                  ${tc.likelihood}
                </span>
              </div>
            </div>

            <p class="text-xs text-slate-300 leading-relaxed">${escapeHtml(tc.impact)}</p>

            ${stepsHtml}

            <div class="pt-3 border-t border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
              <div class="flex items-center gap-2 text-emerald-400">
                <i class="fa-solid fa-shield-halved"></i>
                <span class="text-slate-300"><b class="text-emerald-400">Remediation:</b> ${escapeHtml(tc.remediation_advice)}</span>
              </div>
              <button data-sc-click="h_80" class="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg font-semibold text-[11px] transition-all flex items-center gap-1.5 whitespace-nowrap self-end sm:self-auto">
                <i class="fa-solid fa-wand-magic-sparkles"></i> 1-Click Fix Patch
              </button>
            </div>
          </div>
        `;
      });

      container.innerHTML = html;
    }

    // ==============================================================
    // CORE DIFFERENTIATOR 3: AUTO-DISCOVERY TRIANGULATION RENDERER
    // ==============================================================
    function renderAutoDiscovery(autoDisc) {
      const container = document.getElementById('autoDiscoveryContainer');
      if (!autoDisc || (!autoDisc.discovered_web_targets.length && !autoDisc.discovered_db_targets.length && !autoDisc.discovered_services.length)) {
        container.classList.add('hidden');
        container.innerHTML = '';
        return;
      }

      container.classList.remove('hidden');
      let html = `
        <div class="flex items-center justify-between border-b border-slate-800 pb-3">
          <div class="flex items-center gap-2">
            <i class="fa-solid fa-radar text-indigo-400 text-base"></i>
            <h3 class="text-sm font-bold text-white">Auto-Discovered Infrastructure Footprint (Triangulated)</h3>
          </div>
          <span class="text-xs text-slate-400 font-mono">Parsed: ${autoDisc.source_files.join(', ') || 'Repository configs'}</span>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
      `;

      // Web Targets
      html += `
        <div class="space-y-2">
          <span class="text-xs font-bold text-sky-400 flex items-center gap-1.5">
            <i class="fa-solid fa-globe"></i> Discovered Web Targets (${autoDisc.discovered_web_targets.length})
          </span>
          <div class="space-y-1.5">
      `;
      if (autoDisc.discovered_web_targets.length === 0) {
        html += `<p class="text-xs text-slate-500 italic">No web URLs declared</p>`;
      } else {
        autoDisc.discovered_web_targets.forEach(w => {
          html += `
            <div class="flex items-center justify-between p-2 rounded-xl bg-surface-950 border border-slate-800 text-xs">
              <span class="font-mono text-slate-300 truncate max-w-[170px]" title="${escapeHtml(w)}">${escapeHtml(w)}</span>
              <button data-sc-fn="probeDiscoveredTarget" data-sc-a0="${escapeHtml(w)}" data-sc-a1="website" class="px-2 py-1 rounded bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-200 text-[10px] font-semibold flex items-center gap-1">
                Audit <i class="fa-solid fa-arrow-right text-[8px]"></i>
              </button>
            </div>
          `;
        });
      }
      html += `</div></div>`;

      // Database Targets
      html += `
        <div class="space-y-2">
          <span class="text-xs font-bold text-emerald-400 flex items-center gap-1.5">
            <i class="fa-solid fa-database"></i> Discovered Databases (${autoDisc.discovered_db_targets.length})
          </span>
          <div class="space-y-1.5">
      `;
      if (autoDisc.discovered_db_targets.length === 0) {
        html += `<p class="text-xs text-slate-500 italic">No database configs declared</p>`;
      } else {
        autoDisc.discovered_db_targets.forEach(db => {
          // Mask password if present
          const masked = db.replace(/:\/\/[^:]+:[^@]+@/, '://user:****@');
          html += `
            <div class="flex items-center justify-between p-2 rounded-xl bg-surface-950 border border-slate-800 text-xs">
              <span class="font-mono text-slate-300 truncate max-w-[170px]" title="${escapeHtml(masked)}">${escapeHtml(masked)}</span>
              <button data-sc-fn="probeDiscoveredTarget" data-sc-a0="${escapeHtml(db)}" data-sc-a1="database" class="px-2 py-1 rounded bg-emerald-600/30 hover:bg-emerald-600/50 text-emerald-200 text-[10px] font-semibold flex items-center gap-1">
                Audit <i class="fa-solid fa-arrow-right text-[8px]"></i>
              </button>
            </div>
          `;
        });
      }
      html += `</div></div>`;

      // Docker Services
      html += `
        <div class="space-y-2">
          <span class="text-xs font-bold text-purple-400 flex items-center gap-1.5">
            <i class="fa-solid fa-box"></i> Declared Containers (${autoDisc.discovered_services.length})
          </span>
          <div class="space-y-1.5">
      `;
      if (autoDisc.discovered_services.length === 0) {
        html += `<p class="text-xs text-slate-500 italic">No container services declared</p>`;
      } else {
        autoDisc.discovered_services.forEach(s => {
          html += `
            <div class="flex items-center justify-between p-2 rounded-xl bg-surface-950 border border-slate-800 text-xs">
              <div>
                <span class="font-bold text-slate-200">${escapeHtml(s.name)}</span>
                <span class="text-[10px] text-slate-500 block font-mono">${s.ports.join(', ') || 'internal'}</span>
              </div>
              <span class="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-purple-500/10 text-purple-300 border border-purple-500/20">${s.service_type}</span>
            </div>
          `;
        });
      }
      html += `</div></div></div>`;

      container.innerHTML = html;
    }

    function probeDiscoveredTarget(target, type) {
      if (type === 'website') {
        switchNavTab('domain2');
        const el = document.getElementById('webTargetUrl');
        if (el) el.value = target;
      } else if (type === 'database') {
        switchNavTab('domain3');
        const el = document.getElementById('dbTargetUri');
        if (el) el.value = target;
      }
      showToast(`Pre-filled ${type} target from auto-discovery. Starting audit...`, "info");
      executeScan(type);
    }

    // ==============================================================
    // CORE DIFFERENTIATOR 4: 1-CLICK SELF-HEALING & PATCH ENGINE
    // ==============================================================
    function downloadCurrentPatch() {
      if (!currentScanData) {
        showToast("Run or select a scan first to download remediation patch", "error");
        return;
      }
      downloadAuthenticatedFile(`/api/scans/${currentScanData.scan_id}/patch`, `shieldci_remediation.patch`);
      showToast("Downloading ShieldCI 1-Click Remediation Patch (.patch)...", "success");
    }

    function openPatchModal() {
      if (!currentScanData) return;
      const modal = document.getElementById('patchPreviewModal');
      const codeBox = document.getElementById('patchPreviewContent');
      const patch = currentScanData.unified_patch || "# ShieldCI Automated Remediation\n# No code patches required for this asset.";
      codeBox.innerText = patch;
      modal.classList.remove('hidden');
    }

    function closePatchModal() {
      document.getElementById('patchPreviewModal').classList.add('hidden');
    }

    function copyModalPatch() {
      if (!currentScanData || !currentScanData.unified_patch) return;
      navigator.clipboard.writeText(currentScanData.unified_patch);
      showToast("Unified patch copied to clipboard! Apply via: git apply shieldci-remediation.patch", "success");
    }

    // ==============================================================
    // USER AUTHENTICATION & SESSION MANAGEMENT
    // ==============================================================
    const AUTH_TOKEN_KEY = 'shieldci_auth_token';
    const AUTH_USER_KEY = 'shieldci_user';
    let currentUser = null;

    function getAuthToken() {
      return localStorage.getItem(AUTH_TOKEN_KEY);
    }

    function getAuthHeaders(extraHeaders = {}) {
      const token = getAuthToken();
      const headers = { ...extraHeaders };
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
      return headers;
    }

    let currentQuota = null;

    async function fetchOverviewStats() {
      try {
        const res = await fetch('/api/stats/overview');
        if (!res.ok) return;
        const stats = await res.json();
        const assetsElem = document.getElementById('heroStatAssets');
        const entropyElem = document.getElementById('heroStatEntropy');
        const agentlessElem = document.getElementById('heroStatAgentless');
        const latencyElem = document.getElementById('heroStatLatency');

        if (assetsElem && stats.commits_and_assets !== undefined) {
          assetsElem.textContent = stats.commits_and_assets;
        }
        if (entropyElem && stats.entropy_precision !== undefined) {
          entropyElem.textContent = stats.entropy_precision;
        }
        if (agentlessElem && stats.agentless_ephemeral !== undefined) {
          agentlessElem.textContent = stats.agentless_ephemeral;
        }
        if (latencyElem && stats.avg_latency !== undefined) {
          latencyElem.textContent = stats.avg_latency;
        }
      } catch (err) {
        console.warn("Could not fetch overview stats:", err);
      }
    }

    async function fetchQuota() {
      try {
        const res = await fetch('/api/auth/quota', { headers: getAuthHeaders() });
        if (res.ok) {
          currentQuota = await res.json();
          updateQuotaUI();
        }
      } catch (err) {
        console.warn("Could not fetch quota:", err);
      }
    }

    function updateQuotaUI() {
      const quotaPill = document.getElementById('quotaPill');
      const quotaText = document.getElementById('quotaText');
      const schedGuestLockedCard = document.getElementById('schedGuestLockedCard');
      const schedFormCard = document.getElementById('schedFormCard');
      const historyScopePill = document.getElementById('historyScopePill');

      if (currentUser) {
        if (quotaPill && quotaText) {
          quotaPill.className = "px-3.5 py-2 rounded-xl border bg-emerald-950/40 border-emerald-500/30 text-emerald-300 flex items-center gap-2 text-xs font-semibold backdrop-blur-sm shadow-sm";
          quotaPill.onclick = null;
          quotaText.innerHTML = `<i class="fa-solid fa-star text-amber-400"></i> Unlimited Developer Scans`;
        }
        if (schedGuestLockedCard) schedGuestLockedCard.classList.add('hidden');
        if (schedFormCard) schedFormCard.classList.remove('hidden');
        if (historyScopePill) {
          historyScopePill.className = "text-xs font-semibold px-2.5 py-1 rounded-full bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 flex items-center gap-1.5";
          historyScopePill.innerHTML = `<i class="fa-solid fa-user-shield text-indigo-400"></i> Personal History (${escapeHtml(currentUser.email)})`;
        }
      } else {
        if (schedGuestLockedCard) schedGuestLockedCard.classList.remove('hidden');
        if (schedFormCard) schedFormCard.classList.add('hidden');
        if (historyScopePill) {
          historyScopePill.className = "text-xs font-semibold px-2.5 py-1 rounded-full bg-slate-800 text-slate-300 border border-slate-700 flex items-center gap-1.5";
          historyScopePill.innerHTML = `<i class="fa-solid fa-clock text-slate-400"></i> Guest Temporary History • <button data-sc-click="h_7" class="text-indigo-400 hover:underline font-semibold">Sign In</button> to save`;
        }

        if (quotaPill && quotaText) {
          if (currentQuota) {
            const used = currentQuota.scans_used;
            const max = currentQuota.max_scans;
            const remaining = currentQuota.remaining_scans;

            if (remaining <= 0) {
              quotaPill.className = "px-3.5 py-2 rounded-xl border bg-rose-950/50 border-rose-500/40 text-rose-300 flex items-center gap-2 text-xs font-bold backdrop-blur-sm cursor-pointer hover:bg-rose-900/60 transition-all";
              quotaPill.onclick = () => openAuthModal('signup');
              quotaText.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-rose-400"></i> Guest Quota Reached (${escapeHtml(String(used))}/${escapeHtml(String(max))}) • <span class="text-indigo-300 underline">Sign Up Free</span>`;
            } else {
              quotaPill.className = "px-3.5 py-2 rounded-xl border bg-surface-900/80 border-slate-700/80 text-slate-300 flex items-center gap-2 text-xs font-medium backdrop-blur-sm shadow-sm";
              quotaPill.onclick = null;
              quotaText.innerHTML = `<i class="fa-solid fa-gauge text-indigo-400"></i> Guest Scans: <span class="text-white font-bold">${escapeHtml(String(remaining))}/${escapeHtml(String(max))} left today</span> • <button data-sc-click="h_8" class="text-indigo-400 hover:text-indigo-300 font-semibold underline">Sign In for Unlimited</button>`;
            }
          }
        }
      }
    }

    async function updateDatabaseStatusBadge() {
      const dot = document.getElementById('dbStatusDot');
      const icon = document.getElementById('dbStatusIcon');
      const text = document.getElementById('dbStatusText');
      try {
        const res = await fetch('/api/health');
        if (!res.ok) throw new Error("Health check failed");
        const data = await res.json();
        const engine = data.database?.engine || 'sqlite';
        const connected = Boolean(data.database?.connected);

        if (text) {
          if (engine === 'postgresql') {
            text.textContent = connected ? 'PostgreSQL (Connected)' : 'PostgreSQL (Degraded)';
          } else {
            text.textContent = connected ? 'SQLite (Local)' : 'SQLite (Offline)';
          }
        }
        if (dot) {
          dot.className = `w-2 h-2 rounded-full ${connected ? (engine === 'postgresql' ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400') : 'bg-rose-400'}`;
        }
        if (icon) {
          icon.className = `fa-solid fa-database ${connected ? (engine === 'postgresql' ? 'text-emerald-400' : 'text-amber-400') : 'text-rose-400'} text-[11px]`;
        }
      } catch (e) {
        if (text) text.textContent = 'DB Offline';
        if (dot) dot.className = 'w-2 h-2 rounded-full bg-rose-400';
        if (icon) icon.className = 'fa-solid fa-database text-rose-400 text-[11px]';
      }
    }

    async function refreshDatabaseState(manualToast = false) {
      const icon = document.getElementById('dbStatusIcon');
      if (icon) icon.classList.add('fa-spin');

      try {
        const tasks = [
          updateDatabaseStatusBadge(),
          loadScanHistory(),
          fetchQuota()
        ];
        if (currentUser) {
          tasks.push(loadSchedules());
        }
        if (currentUser && currentUser.role === 'admin') {
          tasks.push(loadSettings());
        }
        await Promise.allSettled(tasks);
        renderSettingsAccountView();

        if (currentUser && currentUser.role === 'admin') {
          const adminSec = document.getElementById('section-admin');
          if (adminSec && !adminSec.classList.contains('hidden')) {
            loadAdminUsers();
          }
        }

        if (manualToast) {
          showToast("Database state and records synchronized.", "info");
        }
      } finally {
        if (icon) {
          setTimeout(() => icon.classList.remove('fa-spin'), 600);
        }
      }
    }


    async function handleAdminInlineLogin(event) {
      event.preventDefault();
      const email = document.getElementById('adminInlineEmail').value.trim();
      const password = document.getElementById('adminInlinePassword').value;
      const btn = document.getElementById('adminInlineSubmitBtn');
      const alertBox = document.getElementById('adminInlineAlert');

      if (alertBox) alertBox.classList.add('hidden');

      if (!email || !password) {
        if (alertBox) {
          alertBox.textContent = "Please enter both administrator email and password.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Authenticating Admin...`;

      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password, required_role: 'admin' })
        });

        const data = await res.json();
        if (!res.ok) {
          throw new Error(formatApiError(data, "Authentication failed. Invalid administrator credentials."));
        }

        if (data.email_verification_required) {
          openEmailVerificationModal(email, data.verification_token, 'admin', data, 'warning');
          return;
        }

        if (data.mfa_required) {
          openMfaChallengeModal(data.mfa_token, 'admin', (verifyData) => {
            if (verifyData.user.role !== 'admin') {
              showToast(`Access Denied: Account '${verifyData.user.email}' is a ${verifyData.user.role}. Administrator login is strictly disabled for other users.`, "error");
              return;
            }
            setAuthState(verifyData.access_token, verifyData.user);
            switchNavTab('admin');
            showToast("Administrator logged in successfully! Full control hub unlocked.", "success");
          });
          return;
        }

        if (data.user.role !== 'admin') {
          throw new Error(`Access Denied: Account '${data.user.email}' is a ${data.user.role}. Administrator login is strictly disabled for other users and developers.`);
        }

        setAuthState(data.access_token, data.user);
        switchNavTab('admin');
        showToast("Administrator logged in successfully! Full control hub unlocked.", "success");
      } catch (err) {
        if (alertBox) {
          alertBox.textContent = err.message;
          alertBox.classList.remove('hidden');
        } else {
          showToast(err.message, "error");
        }
      } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-crown text-slate-950"></i> <span>Sign In to Administrator Console</span>`;
      }
    }

    function switchAdminInlineMode(mode) {
      const loginBtn = document.getElementById('adminInlineTab-login');
      const signupBtn = document.getElementById('adminInlineTab-signup');
      const loginForm = document.getElementById('adminInlineLoginForm');
      const signupForm = document.getElementById('adminInlineSignupForm');
      const title = document.getElementById('adminInlineCardTitle');
      const alertBox = document.getElementById('adminInlineAlert');
      if (alertBox) alertBox.classList.add('hidden');

      if (mode === 'signup') {
        if (signupBtn) signupBtn.className = "px-3 py-1 rounded-lg text-xs font-bold transition-all bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-sm";
        if (loginBtn) loginBtn.className = "px-3 py-1 rounded-lg text-xs font-bold transition-all text-slate-400 hover:text-slate-200";
        if (signupForm) signupForm.classList.remove('hidden');
        if (loginForm) loginForm.classList.add('hidden');
        if (title) title.textContent = "Administrator Sign Up";
      } else {
        if (loginBtn) loginBtn.className = "px-3 py-1 rounded-lg text-xs font-bold transition-all bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-sm";
        if (signupBtn) signupBtn.className = "px-3 py-1 rounded-lg text-xs font-bold transition-all text-slate-400 hover:text-slate-200";
        if (loginForm) loginForm.classList.remove('hidden');
        if (signupForm) signupForm.classList.add('hidden');
        if (title) title.textContent = "Administrator Sign In";
      }
    }

    async function handleAdminInlineSignup(event) {
      event.preventDefault();
      const email = document.getElementById('adminInlineSignupEmail').value.trim();
      const password = document.getElementById('adminInlineSignupPassword').value;
      const full_name = document.getElementById('adminInlineSignupName')?.value.trim() || null;
      const organization = document.getElementById('adminInlineSignupOrg')?.value.trim() || null;
      const btn = document.getElementById('adminInlineSignupSubmitBtn');
      const alertBox = document.getElementById('adminInlineAlert');

      if (alertBox) alertBox.classList.add('hidden');

      if (!email || !password) {
        if (alertBox) {
          alertBox.textContent = "Email address and password are required.";
          alertBox.classList.remove('hidden');
        }
        return;
      }
      if (password.length < 8) {
        if (alertBox) {
          alertBox.textContent = "Password must be at least 8 characters long.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      const origText = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Provisioning Administrator...`;

      try {
        const res = await fetch('/api/auth/signup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email,
            password,
            full_name,
            organization,
            role: 'admin',
            preferred_domain: 'domain_01'
          })
        });

        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Administrator account creation failed.");
        }

        if (data.email_verification_required || !data.access_token) {
          openEmailVerificationModal(email, data.verification_token, 'admin', data);
          return;
        }

        setAuthState(data.access_token, data.user);
        switchNavTab('admin');
        showToast(`Administrator account created! Welcome, ${data.user.full_name || data.user.email}.`, "success");
      } catch (err) {
        if (alertBox) {
          alertBox.textContent = err.message;
          alertBox.classList.remove('hidden');
        } else {
          showToast(err.message, "error");
        }
      } finally {
        btn.disabled = false;
        btn.innerHTML = origText;
      }
    }

    function setAuthState(token, user) {
      if (token) localStorage.setItem(AUTH_TOKEN_KEY, token);
      if (user) {
        localStorage.setItem(AUTH_USER_KEY, JSON.stringify(user));
        currentUser = user;
      }
      updateAuthUI();
      refreshDatabaseState();

      // Role-based automatic workstation redirection
      if (user) {
        if (user.role === 'developer') {
          const pref = user.preferred_domain || 'domain_01';
          const target = pref === 'domain_02' ? 'domain2' : (pref === 'domain_03' ? 'domain3' : 'domain1');
          switchNavTab(target);
          showToast(`Logged in as Developer. Starting Workspace: ${pref === 'domain_02' ? 'Domain 02: Web & API' : (pref === 'domain_03' ? 'Domain 03: DB & Cloud' : 'Domain 01: Code & CI/CD')} (All Domains Unlocked)!`, "success");
        } else if (user.role === 'user') {
          switchNavTab('user');
          showToast(`Welcome to the User Security Portal, ${user.full_name || user.email}!`, "success");
        } else if (user.role === 'admin') {
          switchNavTab('admin');
          showToast(`Welcome Administrator ${user.full_name || user.email}! Multi-Domain Governance active.`, "success");
        }
      }
    }

    function clearAuthState() {
      localStorage.removeItem(AUTH_TOKEN_KEY);
      localStorage.removeItem(AUTH_USER_KEY);
      sessionStorage.removeItem('shieldci_github_session');
      currentUser = null;
      updateAuthUI();
      switchNavTab('home');
      // Auto-refresh all database state and records upon logout
      refreshDatabaseState();
    }

    function updateAuthUI() {
      const guestControls = document.getElementById('authGuestControls');
      const userControls = document.getElementById('authUserControls');
      const userDisplayName = document.getElementById('userDisplayName');
      const userOrgRole = document.getElementById('userOrgRole');
      const userAvatar = document.getElementById('userAvatar');
      const adminNavTab = document.getElementById('navTab-admin');
      const adminSec = document.getElementById('section-admin');
      const isAdmin = currentUser && currentUser.role === 'admin';

      if (currentUser) {
        if (guestControls) guestControls.classList.add('hidden');
        if (userControls) userControls.classList.remove('hidden');

        const name = currentUser.full_name || currentUser.email;
        if (userDisplayName) userDisplayName.textContent = name;

        let sub = currentUser.role || 'developer';
        if (currentUser.organization) sub = `${currentUser.organization} • ${sub}`;
        if (userOrgRole) userOrgRole.textContent = sub;

        if (userAvatar) {
          const initial = (currentUser.full_name ? currentUser.full_name[0] : currentUser.email[0]).toUpperCase();
          userAvatar.textContent = initial;
        }

        if (currentUser.role === 'admin') {
          if (adminNavTab) {
            adminNavTab.classList.remove('hidden');
            adminNavTab.title = "Administrator Console (Full Governance Active)";
          }
        } else {
          if (adminNavTab) {
            adminNavTab.classList.add('hidden');
          }
          if (adminSec) adminSec.classList.add('hidden');
        }

        // If currently on admin section, update gate vs main view
        if (adminSec && !adminSec.classList.contains('hidden')) {
          const gateBox = document.getElementById('adminGateBox');
          const mainContent = document.getElementById('adminMainContent');
          if (currentUser.role === 'admin') {
            if (gateBox) gateBox.classList.add('hidden');
            if (mainContent) mainContent.classList.remove('hidden');
            loadAdminUsers();
          } else {
            if (gateBox) gateBox.classList.remove('hidden');
            if (mainContent) mainContent.classList.add('hidden');
          }
        }
      } else {
        if (guestControls) guestControls.classList.remove('hidden');
        if (userControls) userControls.classList.add('hidden');
        if (adminNavTab) {
          adminNavTab.classList.add('hidden');
        }
        if (adminSec) adminSec.classList.add('hidden');

        if (adminSec && !adminSec.classList.contains('hidden')) {
          const gateBox = document.getElementById('adminGateBox');
          const mainContent = document.getElementById('adminMainContent');
          if (gateBox) gateBox.classList.remove('hidden');
          if (mainContent) mainContent.classList.add('hidden');
        }
      }

      updateUserSettingsUI(false);
    }

    async function initAuth() {
      const storedToken = getAuthToken();
      const storedUser = localStorage.getItem(AUTH_USER_KEY);
      if (storedUser) {
        try {
          currentUser = JSON.parse(storedUser);
          updateAuthUI();
        } catch (e) { }
      }

      if (storedToken) {
        try {
          const res = await fetch('/api/auth/me', {
            headers: { 'Authorization': `Bearer ${storedToken}` }
          });
          if (res.ok) {
            const userData = await res.json();
            setAuthState(storedToken, userData);
          } else if (res.status === 401) {
            clearAuthState();
          }
        } catch (err) {
          console.warn("Could not verify auth session with server:", err);
          updateAuthUI();
          refreshDatabaseState();
        }
      } else {
        updateAuthUI();
        refreshDatabaseState();
      }
    }

    function openAuthModal(tab = 'login') {
      const modal = document.getElementById('authModal');
      modal.classList.remove('hidden');
      switchAuthTab(tab);
      hideAuthAlert();
    }

    function closeAuthModal() {
      const modal = document.getElementById('authModal');
      modal.classList.add('hidden');
      hideAuthAlert();
    }

    function openAdminLoginModal() {
      openAuthModal('admin');
    }

    let currentAuthTabMode = 'login';

    function openUserLoginModal() {
      openAuthModal('login');
    }

    function switchAuthTab(tab) {
      if (tab === 'user') tab = 'login';
      currentAuthTabMode = tab;
      const loginBtn = document.getElementById('authTabBtn-login');
      const userBtn = document.getElementById('authTabBtn-user');
      const adminBtn = document.getElementById('authTabBtn-admin');
      const signupBtn = document.getElementById('authTabBtn-signup');
      const loginForm = document.getElementById('loginForm');
      const signupForm = document.getElementById('signupForm');
      const forgotForm = document.getElementById('forgotPasswordForm');
      const verifyForm = document.getElementById('emailVerifyForm');
      const title = document.getElementById('authModalTitle');
      const submitBtn = document.getElementById('loginSubmitBtn');
      const emailInput = document.getElementById('loginEmail');
      const adminPrompt = document.getElementById('adminSignupPrompt');
      const forgotLink = document.getElementById('modalForgotPassLink');
      const forgotBottomBtn = document.getElementById('modalForgotBottomBtn');
      const passIcon = document.getElementById('modalLoginPassIcon');

      hideAuthAlert();
      if (verifyForm) verifyForm.classList.add('hidden');

      // Toggle admin signup prompt inside login form
      if (adminPrompt) {
        if (tab === 'admin') {
          adminPrompt.classList.remove('hidden');
        } else {
          adminPrompt.classList.add('hidden');
        }
      }

      // Reset all tab button styles
      if (loginBtn) loginBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 text-slate-400 hover:text-slate-200";
      if (userBtn) userBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 text-slate-400 hover:text-slate-200";
      if (adminBtn) adminBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 text-amber-400 hover:text-amber-300";
      if (signupBtn) signupBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 text-slate-400 hover:text-slate-200";

      if (tab === 'verify_email') {
        if (loginForm) loginForm.classList.add('hidden');
        if (signupForm) signupForm.classList.add('hidden');
        if (forgotForm) forgotForm.classList.add('hidden');
        if (verifyForm) verifyForm.classList.remove('hidden');
        if (currentEmailVerifyRoleMode === 'admin') {
          if (adminBtn) adminBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25";
        } else {
          if (loginBtn) loginBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-indigo-600 text-white shadow-md shadow-indigo-600/25";
        }
        if (title) title.innerHTML = '<span class="text-indigo-400"><i class="fa-solid fa-envelope-circle-check"></i> Confirm Email Address</span>';
        return;
      }

      if (tab === 'forgot') {
        if (loginForm) loginForm.classList.add('hidden');
        if (signupForm) signupForm.classList.add('hidden');
        if (forgotForm) forgotForm.classList.remove('hidden');
        if (!currentResetToken) {
          resetForgotPasswordFormState(true);
        }
        if (forgotCurrentRole === 'admin') {
          if (adminBtn) adminBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25";
          if (title) title.innerHTML = '<span class="text-amber-400"><i class="fa-solid fa-crown"></i> Reset Administrator Password</span>';
        } else {
          if (loginBtn) loginBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-indigo-600 text-white shadow-md shadow-indigo-600/25";
          if (title) title.innerHTML = '<span class="text-indigo-400"><i class="fa-solid fa-shield-halved"></i> Reset Account Password</span>';
        }
        return;
      }

      if (forgotForm) forgotForm.classList.add('hidden');

      if (tab === 'admin_signup') {
        if (adminBtn) adminBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25";
        signupForm.classList.remove('hidden');
        loginForm.classList.add('hidden');
        const roleSelect = document.getElementById('signupRole');
        if (roleSelect) roleSelect.value = 'admin';
        handleSignupRoleChange();
        if (title) title.innerHTML = '<span class="text-amber-400"><i class="fa-solid fa-crown"></i> Administrator Sign Up</span>';
        setTimeout(() => document.getElementById('signupEmail')?.focus(), 50);
        return;
      }

      if (tab === 'admin') {
        if (adminBtn) adminBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-gradient-to-r from-amber-500 to-amber-400 text-slate-950 shadow-md shadow-amber-500/25";
        loginForm.classList.remove('hidden');
        signupForm.classList.add('hidden');
        if (title) title.innerHTML = '<span class="text-amber-400"><i class="fa-solid fa-crown"></i> Administrator Sign In</span>';
        if (emailInput && emailInput.value === 'developer@shieldci.io') {
          emailInput.value = '';
        }
        if (emailInput) emailInput.placeholder = "admin@shieldci.io";
        if (passIcon) passIcon.className = "fa-solid fa-lock text-amber-400";
        if (forgotLink) {
          forgotLink.className = "text-[11px] text-amber-400 hover:text-amber-300 hover:underline flex items-center gap-1 font-sans";
          forgotLink.innerHTML = '<i class="fa-solid fa-key text-[10px]"></i> Forgot admin password?';
        }
        if (forgotBottomBtn) {
          forgotBottomBtn.className = "text-xs text-amber-400 hover:text-amber-300 hover:underline flex items-center gap-1 font-medium";
          forgotBottomBtn.innerHTML = '<i class="fa-solid fa-unlock-keyhole text-[11px]"></i> <span>Forgot Admin Password?</span>';
        }
        if (submitBtn) {
          submitBtn.className = "w-full py-3 px-4 rounded-xl font-bold text-sm bg-gradient-to-r from-amber-500 via-amber-400 to-amber-500 hover:from-amber-400 hover:to-amber-300 text-slate-950 shadow-lg shadow-amber-500/25 transition-all duration-200 flex items-center justify-center gap-2";
          submitBtn.innerHTML = '<i class="fa-solid fa-crown text-slate-950"></i> <span>Sign In as Administrator</span>';
        }
        if (emailInput && !emailInput.value) {
          setTimeout(() => document.getElementById('loginEmail')?.focus(), 50);
        } else {
          setTimeout(() => document.getElementById('loginPassword')?.focus(), 50);
        }
      } else if (tab === 'login') {
        if (loginBtn) loginBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-indigo-600 text-white shadow-md shadow-indigo-600/25";
        loginForm.classList.remove('hidden');
        signupForm.classList.add('hidden');
        if (title) title.innerHTML = '<span class="text-indigo-400"><i class="fa-solid fa-shield-halved"></i> Sign In to ShieldCI</span>';
        if (emailInput) emailInput.placeholder = "you@company.com";
        if (passIcon) passIcon.className = "fa-solid fa-lock text-indigo-400";
        if (forgotLink) {
          forgotLink.className = "text-[11px] text-indigo-400 hover:text-indigo-300 hover:underline flex items-center gap-1 font-sans";
          forgotLink.innerHTML = '<i class="fa-solid fa-key text-[10px]"></i> Forgot password?';
        }
        if (forgotBottomBtn) {
          forgotBottomBtn.className = "text-xs text-indigo-400 hover:text-indigo-300 hover:underline flex items-center gap-1 font-medium";
          forgotBottomBtn.innerHTML = '<i class="fa-solid fa-unlock-keyhole text-[11px]"></i> <span>Forgot Password?</span>';
        }
        if (submitBtn) {
          submitBtn.className = "w-full py-3 px-4 rounded-xl font-bold text-sm bg-gradient-to-r from-indigo-600 via-indigo-500 to-indigo-600 hover:from-indigo-500 hover:to-indigo-400 text-white shadow-lg shadow-indigo-600/30 transition-all duration-200 flex items-center justify-center gap-2";
          submitBtn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket"></i> <span>Sign In to ShieldCI</span>';
        }
        setTimeout(() => document.getElementById('loginEmail')?.focus(), 50);
      } else {
        if (signupBtn) signupBtn.className = "py-2 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-1.5 bg-indigo-600 text-white shadow-md shadow-indigo-600/25";
        signupForm.classList.remove('hidden');
        loginForm.classList.add('hidden');
        handleSignupRoleChange();
        setTimeout(() => document.getElementById('signupEmail')?.focus(), 50);
      }
    }

    function handleSignupRoleChange() {
      const role = document.getElementById('signupRole')?.value || 'developer';
      const badge = document.getElementById('signupRoleBadge');
      const hint = document.getElementById('signupRoleHint');
      const icon = document.getElementById('signupRoleIcon');
      const submitBtn = document.getElementById('signupSubmitBtn');
      const title = document.getElementById('authModalTitle');

      if (role === 'admin') {
        if (badge) badge.innerHTML = `<span class="text-amber-400 font-bold"><i class="fa-solid fa-crown text-[10px]"></i> Administrator (Owner Only)</span>`;
        if (hint) hint.innerHTML = `<i class="fa-solid fa-shield-halved text-amber-400"></i> Platform governance is restricted to server-configured platform administrators.`;
        if (icon) icon.className = "fa-solid fa-crown text-amber-400";
        if (submitBtn) {
          submitBtn.className = "w-full py-3 px-4 rounded-xl font-bold text-sm bg-gradient-to-r from-amber-500 via-amber-400 to-amber-500 hover:from-amber-400 hover:to-amber-300 text-slate-950 shadow-lg shadow-amber-500/25 transition-all duration-200 flex items-center justify-center gap-2";
          submitBtn.innerHTML = `<i class="fa-solid fa-crown text-slate-950"></i> <span>Sign Up as Administrator</span>`;
        }
        if (title && (currentAuthTabMode === 'signup' || currentAuthTabMode === 'admin_signup')) {
          title.innerHTML = '<span class="text-amber-400"><i class="fa-solid fa-crown"></i> Administrator Sign Up</span>';
        }
      } else {
        if (badge) badge.innerHTML = `<span class="text-indigo-400 font-semibold">Developer Account</span>`;
        if (hint) hint.innerHTML = `<i class="fa-solid fa-circle-check text-emerald-400"></i> Standard developer account with access across Domain 01, Domain 02, and Domain 03.`;
        if (icon) icon.className = "fa-solid fa-id-badge text-indigo-400";
        if (submitBtn) {
          submitBtn.className = "w-full py-3 px-4 rounded-xl font-bold text-sm bg-gradient-to-r from-indigo-600 via-indigo-500 to-indigo-600 hover:from-indigo-500 hover:to-indigo-400 text-white shadow-lg shadow-indigo-600/30 transition-all duration-200 flex items-center justify-center gap-2";
          submitBtn.innerHTML = `<i class="fa-solid fa-user-plus"></i> <span>Create ShieldCI Account</span>`;
        }
        if (title && (currentAuthTabMode === 'signup' || currentAuthTabMode === 'admin_signup')) {
          title.innerHTML = '<span class="text-indigo-400"><i class="fa-solid fa-user-plus"></i> Create ShieldCI Account</span>';
        }
      }
    }

    function toggleAuthPassword(inputId, iconId) {
      const input = document.getElementById(inputId);
      const icon = document.getElementById(iconId);
      if (!input || !icon) return;
      if (input.type === 'password') {
        input.type = 'text';
        icon.classList.remove('fa-eye');
        icon.classList.add('fa-eye-slash');
      } else {
        input.type = 'password';
        icon.classList.remove('fa-eye-slash');
        icon.classList.add('fa-eye');
      }
    }

    function showAuthAlert(message, type = 'error') {
      const alert = document.getElementById('authModalAlert');
      const icon = document.getElementById('authAlertIcon');
      const msg = document.getElementById('authAlertMsg');

      alert.className = 'p-3 rounded-xl text-xs flex items-start gap-2.5';
      if (type === 'error') {
        alert.classList.add('bg-rose-500/10', 'text-rose-400', 'border', 'border-rose-500/20');
        icon.className = 'fa-solid fa-circle-exclamation mt-0.5 text-rose-400';
      } else if (type === 'warning') {
        alert.classList.add('bg-amber-500/10', 'text-amber-300', 'border', 'border-amber-500/30');
        icon.className = 'fa-solid fa-triangle-exclamation mt-0.5 text-amber-400';
      } else {
        alert.classList.add('bg-emerald-500/10', 'text-emerald-400', 'border', 'border-emerald-500/20');
        icon.className = 'fa-solid fa-circle-check mt-0.5 text-emerald-400';
      }
      msg.textContent = message;
      alert.classList.remove('hidden');
    }

    function hideAuthAlert() {
      const alert = document.getElementById('authModalAlert');
      if (alert) alert.classList.add('hidden');
    }

    async function handleLoginSubmit(event) {
      event.preventDefault();
      const email = document.getElementById('loginEmail').value.trim();
      const password = document.getElementById('loginPassword').value;
      const btn = document.getElementById('loginSubmitBtn');
      const originalText = btn.innerHTML;

      if (!email || !password) {
        showAuthAlert("Please enter both email and password.", "error");
        return;
      }

      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-circle-notch animate-spin"></i> <span>Signing In...</span>`;

      try {
        const loginPayload = { email, password };
        if (currentAuthTabMode === 'admin') {
          loginPayload.required_role = 'admin';
        }

        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(loginPayload)
        });

        const data = await res.json();
        if (!res.ok) {
          showAuthAlert(data.detail || "Authentication failed. Please check credentials.", "error");
          return;
        }

        if (data.email_verification_required) {
          openEmailVerificationModal(email, data.verification_token, currentAuthTabMode, data, 'warning');
          return;
        }

        completeVerifiedAuthResponse(data, currentAuthTabMode);
      } catch (err) {
        showAuthAlert(`Network error: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.innerHTML = originalText;
      }
    }

    async function handleSignupSubmit(event) {
      event.preventDefault();
      const email = document.getElementById('signupEmail').value.trim();
      const password = document.getElementById('signupPassword').value;
      const full_name = document.getElementById('signupFullName').value.trim() || null;
      const organization = document.getElementById('signupOrg').value.trim() || null;
      const btn = document.getElementById('signupSubmitBtn');
      const originalText = btn.innerHTML;

      if (!email || !password) {
        showAuthAlert("Email and password are required.", "error");
        return;
      }
      if (password.length < 8) {
        showAuthAlert("Password must be at least 8 characters long.", "error");
        return;
      }

      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-circle-notch animate-spin"></i> <span>Creating Account...</span>`;

      try {
        const preferred_domain = document.getElementById('signupPreferredDomain')?.value || 'domain_01';
        const role = document.getElementById('signupRole')?.value || 'developer';

        const res = await fetch('/api/auth/signup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password, full_name, organization, role, preferred_domain })
        });

        const data = await res.json();
        if (!res.ok) {
          showAuthAlert(data.detail || "Signup failed. Please try again.", "error");
          return;
        }

        if (data.email_verification_required || !data.access_token) {
          openEmailVerificationModal(email, data.verification_token, role === 'admin' ? 'admin' : 'login', data);
          return;
        }

        setAuthState(data.access_token, data.user);
        closeAuthModal();
        if (data.user.role === 'admin') {
          switchNavTab('admin');
          showToast(`Welcome, Administrator ${data.user.full_name || data.user.email}! Console unlocked.`, "success");
        } else {
          showToast(`Welcome to ShieldCI, ${data.user.full_name || data.user.email}! Account created.`, "success");
        }
      } catch (err) {
        showAuthAlert(`Network error: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.innerHTML = originalText;
      }
    }

    // ==========================================
    // EMAIL CONFIRMATION SUBSYSTEM (Signup & First Login)
    // ==========================================
    let currentEmailVerifyToken = null;
    let currentEmailVerifyEmail = '';
    let currentEmailVerifyRoleMode = 'login';

    function completeVerifiedAuthResponse(data, roleMode = 'login') {
      if (data.mfa_required) {
        closeAuthModal();
        openMfaChallengeModal(data.mfa_token, roleMode, (verifyData) => {
          if (roleMode === 'admin' && verifyData.user?.role !== 'admin') {
            showToast(`Access Denied: Account '${verifyData.user.email}' is a ${verifyData.user.role}. Administrator login is strictly disabled for other users.`, "error");
            return;
          }
          setAuthState(verifyData.access_token, verifyData.user);
          showToast(`Welcome, ${verifyData.user.full_name || verifyData.user.email}!`, "success");
          if (verifyData.user.role === 'admin' && roleMode === 'admin') {
            switchNavTab('admin');
          }
        });
        return;
      }

      if (roleMode === 'admin' && data.user?.role !== 'admin') {
        showAuthAlert(`Access Denied: Account '${data.user?.email || ''}' is a ${data.user?.role || 'developer'}. Administrator login is strictly disabled for other users and developers.`, "error");
        return;
      }

      if (data.access_token && data.user) {
        setAuthState(data.access_token, data.user);
        closeAuthModal();
        if (data.mfa_enrollment_required && !data.user?.mfa_enabled) {
          showToast(data.message || "Platform policy requires MFA enrollment. Please configure 2FA now.", "warning");
          if (data.user?.role === 'admin') {
            switchNavTab('admin');
            switchAdminSubTab('mfa');
            openMfaSetupModal('admin');
          } else {
            switchNavTab('settings');
            openMfaSetupModal('user');
          }
        } else {
          showToast(data.message || `Welcome, ${data.user.full_name || data.user.email}!`, "success");
        }
      }
    }

    function openEmailVerificationModal(email, verificationToken, roleMode = 'login', apiData = null, alertType = 'success') {
      currentEmailVerifyEmail = (email || '').trim();
      currentEmailVerifyToken = verificationToken || null;
      currentEmailVerifyRoleMode = roleMode === 'admin' ? 'admin' : 'login';

      openAuthModal('verify_email');

      const emailEl = document.getElementById('emailVerifyTargetEmail');
      const codeInput = document.getElementById('emailVerifyCodeInput');
      const demoBox = document.getElementById('emailVerifyDemoBox');
      const dispCode = document.getElementById('emailVerifyDispCode');

      if (emailEl) emailEl.textContent = currentEmailVerifyEmail;
      if (codeInput) codeInput.value = '';

      if (apiData && apiData.verification_code) {
        if (dispCode) dispCode.textContent = apiData.verification_code;
        if (demoBox) demoBox.classList.remove('hidden');
        if (codeInput) codeInput.value = apiData.verification_code;
      } else {
        if (dispCode) dispCode.textContent = '------';
        if (demoBox) demoBox.classList.add('hidden');
      }

      showAuthAlert(
        apiData?.message || `Confirmation email sent to ${currentEmailVerifyEmail}. Enter the 6-digit code or click the email confirmation link.`,
        alertType
      );
      setTimeout(() => document.getElementById('emailVerifyCodeInput')?.focus(), 60);
    }

    function cancelEmailVerificationFlow() {
      currentEmailVerifyToken = null;
      switchAuthTab(currentEmailVerifyRoleMode === 'admin' ? 'admin' : 'login');
    }

    function autoFillEmailVerifyCode() {
      const disp = document.getElementById('emailVerifyDispCode');
      const input = document.getElementById('emailVerifyCodeInput');
      if (disp && input && disp.textContent && disp.textContent !== '------') {
        input.value = disp.textContent.trim();
        showToast("Confirmation code auto-filled!", "info");
        input.focus();
      }
    }

    async function handleEmailVerificationSubmit(event) {
      event.preventDefault();
      const code = (document.getElementById('emailVerifyCodeInput')?.value || '').trim();
      const btn = document.getElementById('emailVerifySubmitBtn');
      const originalText = btn ? btn.innerHTML : '';

      if (!currentEmailVerifyToken) {
        showAuthAlert("Confirmation session expired. Click 'Resend Confirmation Email' to receive a new code.", "error");
        return;
      }
      if (!code) {
        showAuthAlert("Please enter the 6-digit confirmation code from your email.", "error");
        return;
      }

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-circle-notch animate-spin"></i> <span>Confirming Email...</span>`;
      }
      hideAuthAlert();

      try {
        const res = await fetch('/api/auth/email/confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            verification_token: currentEmailVerifyToken,
            code: code
          })
        });
        const data = await res.json();
        if (!res.ok) {
          const detail = data.detail || "Invalid confirmation code. Please check your email and try again.";
          if (res.status === 429 || detail.toLowerCase().includes('expired') || detail.toLowerCase().includes('already been used')) {
            currentEmailVerifyToken = null;
          }
          showAuthAlert(detail, "error");
          return;
        }

        currentEmailVerifyToken = null;
        completeVerifiedAuthResponse(data, currentEmailVerifyRoleMode);
      } catch (err) {
        showAuthAlert(`Network error: ${err.message}`, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = originalText;
        }
      }
    }

    async function resendVerificationEmail() {
      const btn = document.getElementById('emailVerifyResendBtn');
      const originalText = btn ? btn.innerHTML : '';
      if (!currentEmailVerifyToken && !currentEmailVerifyEmail) {
        showAuthAlert("Please sign in again to request a new confirmation email.", "error");
        return;
      }

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin text-[10px]"></i> Sending...`;
      }

      try {
        const res = await fetch('/api/auth/email/resend', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            verification_token: currentEmailVerifyToken,
            email: currentEmailVerifyEmail || null
          })
        });
        const data = await res.json();
        if (!res.ok) {
          showAuthAlert(data.detail || "Unable to resend confirmation email.", "error");
          return;
        }
        if (data.verification_token) {
          currentEmailVerifyToken = data.verification_token;
        }
        const demoBox = document.getElementById('emailVerifyDemoBox');
        const dispCode = document.getElementById('emailVerifyDispCode');
        const codeInput = document.getElementById('emailVerifyCodeInput');
        if (data.verification_code) {
          if (dispCode) dispCode.textContent = data.verification_code;
          if (demoBox) demoBox.classList.remove('hidden');
          if (codeInput) codeInput.value = data.verification_code;
        }
        showAuthAlert(data.message || `A fresh confirmation email has been sent to ${currentEmailVerifyEmail}.`, "success");
      } catch (err) {
        showAuthAlert(`Network error: ${err.message}`, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = originalText;
        }
      }
    }

    async function handleVerifyEmailLinkOnLoad() {
      const params = new URLSearchParams(window.location.search || '');
      const verifyToken = (params.get('verify_email') || '').trim();
      if (!verifyToken) {
        return;
      }

      params.delete('verify_email');
      const remaining = params.toString();
      const cleanUrl = `${window.location.pathname}${remaining ? '?' + remaining : ''}${window.location.hash || ''}`;
      window.history.replaceState({}, document.title, cleanUrl);

      showToast("Confirming your ShieldCI email address...", "info");
      try {
        const res = await fetch('/api/auth/email/confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: verifyToken })
        });
        const data = await res.json();
        if (!res.ok) {
          openAuthModal('login');
          showAuthAlert(data.detail || "Confirmation link is invalid or expired. Please sign in to request a new confirmation email.", "error");
          return;
        }
        completeVerifiedAuthResponse(data, data.user?.role === 'admin' ? 'admin' : 'login');
      } catch (err) {
        openAuthModal('login');
        showAuthAlert(`Failed to confirm email link: ${err.message}`, "error");
      }
    }

    // ==========================================
    // FORGOT PASSWORD SUBSYSTEM (Admin & Users)
    // ==========================================
    let forgotCurrentRole = 'user';
    let currentResetToken = null;

    function resetForgotPasswordFormState(resetToStep1 = true) {
      ['forgotCode', 'forgotNewPassword', 'forgotConfirmPassword', 'forgotMfaCode'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      const disp = document.getElementById('forgotDispCode');
      if (disp) disp.textContent = '------';
      const mfaWrapper = document.getElementById('forgotMfaWrapper');
      if (mfaWrapper) mfaWrapper.classList.add('hidden');

      if (resetToStep1) {
        currentResetToken = null;
        const confirmedEmail = document.getElementById('forgotConfirmedEmail');
        if (confirmedEmail) confirmedEmail.textContent = '';
        const step1 = document.getElementById('forgotStep1');
        const step2 = document.getElementById('forgotStep2');
        if (step1) step1.classList.remove('hidden');
        if (step2) step2.classList.add('hidden');
      }
    }

    function openForgotPasswordFromSession() {
      closeUserPasswordModal();
      const role = (currentUser && currentUser.role === 'admin') ? 'admin' : 'user';
      const email = (currentUser && currentUser.email) ? currentUser.email : '';
      openForgotPasswordFlow(role, email);
    }

    function openForgotPasswordFlow(role = 'user', prefillEmail = '') {
      forgotCurrentRole = role === 'admin' ? 'admin' : 'user';
      currentResetToken = null;
      openAuthModal('forgot');
      setForgotRole(forgotCurrentRole);
      resetForgotPasswordFormState(true);

      // Pre-fill email
      const emailInput = document.getElementById('forgotEmail');
      let targetEmail = (prefillEmail || '').trim();
      if (!targetEmail) {
        if (role === 'admin') {
          targetEmail = (document.getElementById('adminInlineEmail')?.value || '').trim();
        } else {
          targetEmail = (document.getElementById('userLoginEmail')?.value || document.getElementById('loginEmail')?.value || '').trim();
        }
      }
      if (emailInput) {
        emailInput.value = targetEmail;
        setTimeout(() => {
          if (!targetEmail) {
            emailInput.focus();
          } else {
            document.getElementById('forgotRequestBtn')?.focus();
          }
        }, 60);
      }
    }

    function cancelForgotPasswordFlow() {
      switchAuthTab(forgotCurrentRole === 'admin' ? 'admin' : 'login');
    }

    function toggleForgotRole() {
      setForgotRole(forgotCurrentRole === 'admin' ? 'user' : 'admin');
    }

    function setForgotRole(role) {
      forgotCurrentRole = role === 'admin' ? 'admin' : 'user';
      const badge = document.getElementById('forgotRoleBadge');
      const toggleText = document.getElementById('forgotToggleRoleText');
      const emailIcon = document.getElementById('forgotEmailIcon');
      const emailInput = document.getElementById('forgotEmail');
      const submitBtn = document.getElementById('forgotRequestBtn');
      const modalTitle = document.getElementById('authModalTitle');

      if (role === 'admin') {
        if (badge) {
          badge.innerHTML = `
            <span class="w-7 h-7 rounded-lg bg-amber-500/20 text-amber-400 flex items-center justify-center text-xs shadow-sm">
              <i class="fa-solid fa-crown"></i>
            </span>
            <div>
              <div class="font-bold text-amber-300 flex items-center gap-1.5">Administrator Account <span class="text-[9px] bg-amber-500/20 text-amber-300 px-1.5 py-0.5 rounded uppercase font-mono">Owner</span></div>
              <div class="text-[10px] text-slate-400">Platform Governance Password Recovery</div>
            </div>
          `;
        }
        if (toggleText) toggleText.textContent = "Switch to User Reset";
        if (emailIcon) emailIcon.className = "fa-solid fa-crown text-amber-400";
        if (emailInput && (!emailInput.value || emailInput.value === 'you@company.com')) {
          emailInput.placeholder = "admin@shieldci.io";
        }
        if (submitBtn) {
          submitBtn.className = "w-full py-3 px-4 rounded-xl font-bold text-sm bg-gradient-to-r from-amber-500 via-amber-400 to-amber-500 hover:from-amber-400 hover:to-amber-300 text-slate-950 shadow-lg shadow-amber-500/25 transition-all duration-200 flex items-center justify-center gap-2";
          submitBtn.innerHTML = '<i class="fa-solid fa-paper-plane text-slate-950"></i> <span>Send Admin Reset Code</span>';
        }
        if (modalTitle) modalTitle.innerHTML = '<span class="text-amber-400"><i class="fa-solid fa-crown"></i> Reset Administrator Password</span>';
      } else {
        if (badge) {
          badge.innerHTML = `
            <span class="w-7 h-7 rounded-lg bg-indigo-500/20 text-indigo-400 flex items-center justify-center text-xs shadow-sm">
              <i class="fa-solid fa-user-shield"></i>
            </span>
            <div>
              <div class="font-bold text-slate-200 flex items-center gap-1.5">User / Developer Account <span class="text-[9px] bg-indigo-500/20 text-indigo-300 px-1.5 py-0.5 rounded uppercase font-mono">Developer</span></div>
              <div class="text-[10px] text-slate-400">Self-Service Account Password Recovery</div>
            </div>
          `;
        }
        if (toggleText) toggleText.textContent = "Switch to Admin Reset";
        if (emailIcon) emailIcon.className = "fa-solid fa-envelope text-indigo-400";
        if (emailInput && (!emailInput.value || emailInput.value === 'admin@shieldci.io')) {
          emailInput.placeholder = "you@company.com";
        }
        if (submitBtn) {
          submitBtn.className = "w-full py-3 px-4 rounded-xl font-bold text-sm bg-gradient-to-r from-indigo-600 via-indigo-500 to-indigo-600 hover:from-indigo-500 hover:to-indigo-400 text-white shadow-lg shadow-indigo-600/30 transition-all duration-200 flex items-center justify-center gap-2";
          submitBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> <span>Send Reset Verification Code</span>';
        }
        if (modalTitle) modalTitle.innerHTML = '<span class="text-indigo-400"><i class="fa-solid fa-shield-halved"></i> Reset Account Password</span>';
      }
    }

    function backToForgotStep1() {
      const step1 = document.getElementById('forgotStep1');
      const step2 = document.getElementById('forgotStep2');
      if (step1) step1.classList.remove('hidden');
      if (step2) step2.classList.add('hidden');
      hideAuthAlert();
      setTimeout(() => document.getElementById('forgotEmail')?.focus(), 50);
    }

    function autoFillForgotCode() {
      const disp = document.getElementById('forgotDispCode');
      const input = document.getElementById('forgotCode');
      if (disp && input && disp.textContent && disp.textContent !== '------') {
        input.value = disp.textContent.trim();
        showToast("Verification code auto-filled!", "info");
        document.getElementById('forgotNewPassword')?.focus();
      }
    }

    async function submitForgotPasswordRequest(email, btn) {
      const cleanEmail = (email || '').trim();
      const targetBtn = btn || document.getElementById('forgotRequestBtn');
      const originalText = targetBtn ? targetBtn.innerHTML : '';

      if (!cleanEmail) {
        showAuthAlert("Please enter your account email address.", "error");
        return;
      }

      if (targetBtn) {
        targetBtn.disabled = true;
        targetBtn.innerHTML = `<i class="fa-solid fa-circle-notch animate-spin"></i> <span>Requesting Reset Code...</span>`;
      }
      hideAuthAlert();

      try {
        const res = await fetch('/api/auth/password/reset-request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: cleanEmail, role: forgotCurrentRole })
        });

        const data = await res.json();
        if (!res.ok) {
          showAuthAlert(data.detail || "Unable to request password reset. Please verify email.", "error");
          return;
        }

        currentResetToken = data.reset_token;
        resetForgotPasswordFormState(false);

        // Switch to Step 2
        document.getElementById('forgotStep1').classList.add('hidden');
        document.getElementById('forgotStep2').classList.remove('hidden');

        // Populate step 2 info
        document.getElementById('forgotConfirmedEmail').textContent = data.email;
        if (data.reset_code) {
          document.getElementById('forgotDispCode').textContent = data.reset_code;
          document.getElementById('forgotCode').value = data.reset_code;
        } else {
          document.getElementById('forgotDispCode').textContent = 'Check your registered email inbox';
          document.getElementById('forgotCode').value = '';
        }

        // Toggle MFA wrapper if required
        const mfaWrapper = document.getElementById('forgotMfaWrapper');
        if (mfaWrapper) {
          if (data.mfa_required) {
            mfaWrapper.classList.remove('hidden');
          } else {
            mfaWrapper.classList.add('hidden');
          }
        }

        showAuthAlert(data.message || "Reset verification code generated! Set your new password below.", "success");
        setTimeout(() => {
          if (data.reset_code) {
            document.getElementById('forgotNewPassword')?.focus();
          } else {
            document.getElementById('forgotCode')?.focus();
          }
        }, 60);
      } catch (err) {
        showAuthAlert(`Network error: ${err.message}`, "error");
      } finally {
        if (targetBtn) {
          targetBtn.disabled = false;
          targetBtn.innerHTML = originalText;
        }
      }
    }

    async function handleForgotPasswordRequest(event) {
      event.preventDefault();
      const email = document.getElementById('forgotEmail')?.value || '';
      const btn = document.getElementById('forgotRequestBtn');
      await submitForgotPasswordRequest(email, btn);
    }

    async function resendForgotPasswordCode() {
      const emailInput = document.getElementById('forgotEmail');
      const confirmedEl = document.getElementById('forgotConfirmedEmail');
      const email = (emailInput?.value || confirmedEl?.textContent || '').trim();
      if (emailInput && email && !emailInput.value) {
        emailInput.value = email;
      }
      if (!email) {
        backToForgotStep1();
        showAuthAlert("Please enter your account email address to receive a new code.", "error");
        return;
      }
      await submitForgotPasswordRequest(email, document.getElementById('forgotResendCodeBtn'));
    }

    async function handleForgotPasswordConfirm(event) {
      event.preventDefault();
      const code = document.getElementById('forgotCode').value.trim();
      const newPassword = document.getElementById('forgotNewPassword').value;
      const confirmPassword = document.getElementById('forgotConfirmPassword').value;
      const mfaCode = document.getElementById('forgotMfaCode')?.value.trim() || null;
      const btn = document.getElementById('forgotConfirmBtn');
      const originalText = btn.innerHTML;

      if (!currentResetToken) {
        showAuthAlert("Reset session expired. Click 'Send New Code' or request a new code to continue.", "error");
        return;
      }
      if (!code) {
        showAuthAlert("Please enter the verification code.", "error");
        return;
      }
      if (newPassword.length < 8) {
        showAuthAlert("New password must be at least 8 characters long.", "error");
        return;
      }
      if (newPassword !== confirmPassword) {
        showAuthAlert("Passwords do not match. Please ensure both fields are identical.", "error");
        return;
      }

      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-circle-notch animate-spin"></i> <span>Updating Password...</span>`;
      hideAuthAlert();

      try {
        const payload = {
          reset_token: currentResetToken,
          code: code,
          new_password: newPassword,
          confirm_password: confirmPassword
        };
        if (mfaCode) {
          payload.mfa_code = mfaCode;
        }

        const res = await fetch('/api/auth/password/reset-confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        const data = await res.json();
        if (!res.ok) {
          const detail = data.detail || "Password reset failed. Please check your verification code.";
          const lowerDetail = detail.toLowerCase();
          if (res.status === 429 || lowerDetail.includes('expired') || lowerDetail.includes('already been used') || lowerDetail.includes('locked')) {
            currentResetToken = null;
          }
          showAuthAlert(detail, "error");
          return;
        }

        resetForgotPasswordFormState(true);

        // Success! Set auth state if access token returned
        if (data.access_token && data.user) {
          setAuthState(data.access_token, data.user);
          closeAuthModal();
          if (data.user.role === 'admin') {
            switchNavTab('admin');
            showToast("Administrator password reset successfully! Full control hub unlocked.", "success");
          } else {
            showToast(`Password reset successfully! Welcome back, ${data.user.full_name || data.user.email}!`, "success");
          }
        } else {
          showToast("Password reset successfully! Please sign in with your new password.", "success");
          switchAuthTab(forgotCurrentRole === 'admin' ? 'admin' : 'login');
        }
      } catch (err) {
        showAuthAlert(`Network error: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.innerHTML = originalText;
      }
    }

    // ==========================================
    // THEME MANAGEMENT SUBSYSTEM
    // ==========================================
    const SHIELDCI_THEMES = [
      {
        id: 'cyber-dark',
        name: 'Cyber Midnight',
        subtitle: 'Signature Obsidian & Electric Cyan',
        badge: 'Default',
        bgPreview: '#080c16',
        accentPreview: '#6366f1',
        borderPreview: 'rgba(99, 102, 241, 0.4)',
        icon: 'fa-shield-halved',
        glowColor: 'rgba(99, 102, 241, 0.25)'
      },
      {
        id: 'matrix',
        name: 'Terminal Matrix',
        subtitle: 'SOC Hacker Phosphor & Emerald',
        badge: 'CyberSec',
        bgPreview: '#030d08',
        accentPreview: '#10b981',
        borderPreview: 'rgba(16, 185, 129, 0.4)',
        icon: 'fa-terminal',
        glowColor: 'rgba(16, 185, 129, 0.25)'
      },
      {
        id: 'oled',
        name: 'Deep OLED Black',
        subtitle: 'True Zero-Emissive Contrast',
        badge: 'Pro OLED',
        bgPreview: '#000000',
        accentPreview: '#38bdf8',
        borderPreview: 'rgba(255, 255, 255, 0.3)',
        icon: 'fa-moon',
        glowColor: 'rgba(56, 189, 248, 0.2)'
      },
      {
        id: 'solar',
        name: 'Solar Violet',
        subtitle: 'Cyberpunk Neon & Electric Violet',
        badge: 'Vibrant',
        bgPreview: '#0c0717',
        accentPreview: '#a855f7',
        borderPreview: 'rgba(168, 85, 247, 0.4)',
        icon: 'fa-bolt',
        glowColor: 'rgba(168, 85, 247, 0.25)'
      },
      {
        id: 'light',
        name: 'Daylight Enterprise',
        subtitle: 'High-Legibility Daylight Mode',
        badge: 'Clean Light',
        bgPreview: '#f8fafc',
        accentPreview: '#4f46e5',
        borderPreview: 'rgba(79, 70, 229, 0.4)',
        icon: 'fa-sun',
        glowColor: 'rgba(79, 70, 229, 0.15)'
      }
    ];

    function getActiveTheme() {
      return localStorage.getItem('shieldci_theme') || localStorage.getItem('shieldci_platform_default_theme') || 'cyber-dark';
    }

    function applyTheme(themeId, notify = false) {
      const validThemes = ['cyber-dark', 'matrix', 'oled', 'solar', 'light'];
      if (!validThemes.includes(themeId)) themeId = 'cyber-dark';

      document.body.classList.remove('theme-matrix', 'theme-oled', 'theme-solar', 'theme-light', 'theme-cyber-dark');
      document.documentElement.classList.remove('light-mode');

      if (themeId !== 'cyber-dark') {
        document.body.classList.add(`theme-${themeId}`);
        if (themeId === 'light') {
          document.documentElement.classList.add('light-mode');
          document.documentElement.classList.remove('dark');
        } else {
          document.documentElement.classList.add('dark');
        }
      } else {
        document.documentElement.classList.add('dark');
        document.body.classList.add('theme-cyber-dark');
      }

      localStorage.setItem('shieldci_theme', themeId);
      updateThemeUI(themeId);

      if (notify) {
        const tObj = SHIELDCI_THEMES.find(t => t.id === themeId);
        showToast(`Theme switched to ${tObj ? tObj.name : themeId}`, "info");
      }
    }

    function cycleQuickTheme() {
      const current = getActiveTheme();
      const index = SHIELDCI_THEMES.findIndex(t => t.id === current);
      const nextIndex = (index + 1) % SHIELDCI_THEMES.length;
      applyTheme(SHIELDCI_THEMES[nextIndex].id, true);
    }

    function renderThemeGrid(containerId, activeThemeId) {
      const container = document.getElementById(containerId);
      if (!container) return;

      container.innerHTML = SHIELDCI_THEMES.map(t => {
        const isActive = t.id === activeThemeId;
        return `
          <div data-sc-fn="applyTheme" data-sc-a0="${escapeHtml(t.id)}" data-sc-a1="true" 
               class="theme-card-option p-3.5 rounded-xl border transition-all flex flex-col justify-between ${isActive
            ? 'bg-indigo-600/10 border-indigo-500 shadow-md shadow-indigo-500/20 ring-1 ring-indigo-500/40'
            : 'bg-surface-900/90 hover:bg-surface-850 border-slate-800 hover:border-slate-700'
          }">
            <div>
              <div class="h-10 rounded-lg mb-3 p-1.5 flex items-center justify-between border border-slate-700/60 shadow-inner relative overflow-hidden" 
                   style="background: ${t.bgPreview};">
                <div class="flex items-center gap-1.5">
                  <span class="w-4 h-4 rounded-full border border-white/20 flex items-center justify-center text-[8px]" 
                        style="background: ${t.accentPreview}; color: white;">
                    <i class="fa-solid ${t.icon}"></i>
                  </span>
                  <span class="w-8 h-1.5 rounded-full" style="background: ${t.accentPreview}; opacity: 0.8;"></span>
                </div>
                <span class="text-[9px] font-mono px-1.5 py-0.5 rounded border border-white/10" 
                      style="background: ${t.glowColor}; color: ${t.accentPreview};">
                  ${t.badge}
                </span>
              </div>

              <div class="flex items-center justify-between gap-1">
                <h4 class="text-xs font-bold text-slate-100 flex items-center gap-1">
                  ${t.name}
                </h4>
                ${isActive
            ? `<span class="text-[10px] font-bold text-emerald-400 flex items-center gap-1"><i class="fa-solid fa-circle-check text-[9px]"></i></span>`
            : ''}
              </div>
              <p class="text-[10px] text-slate-400 mt-0.5 line-clamp-1">${t.subtitle}</p>
            </div>

            <div class="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between">
              <span class="text-[10px] font-mono ${isActive ? 'text-indigo-400 font-bold' : 'text-slate-400'}">
                ${isActive ? 'Active Preset' : 'Apply Theme'}
              </span>
              <i class="fa-solid fa-arrow-right text-[9px] ${isActive ? 'text-indigo-400' : 'text-slate-400'}"></i>
            </div>
          </div>
        `;
      }).join('');
    }

    function updateThemeUI(themeId) {
      renderThemeGrid('userThemeGrid', themeId);
      renderThemeGrid('adminThemeGrid', themeId);

      const userBadge = document.getElementById('userCurrentThemeBadge');
      const tObj = SHIELDCI_THEMES.find(t => t.id === themeId) || SHIELDCI_THEMES[0];
      if (userBadge) {
        userBadge.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span> Active Theme: ${escapeHtml(tObj.name)}`;
      }

      const headerIcon = document.getElementById('headerThemeIcon');
      const headerBtn = document.getElementById('headerThemeBtn');
      if (headerBtn) {
        headerBtn.title = `Switch Theme (Active: ${tObj.name})`;
      }
      if (headerIcon) {
        headerIcon.className = `fa-solid ${tObj.icon} text-indigo-400 text-[11px]`;
      }

      const adminSelect = document.getElementById('adminGlobalDefaultThemeSelect');
      if (adminSelect) {
        const defaultTheme = localStorage.getItem('shieldci_platform_default_theme') || 'cyber-dark';
        adminSelect.value = defaultTheme;
      }
    }

    function setEnterpriseDefaultTheme() {
      const sel = document.getElementById('adminGlobalDefaultThemeSelect');
      if (!sel) return;
      const val = sel.value;
      localStorage.setItem('shieldci_platform_default_theme', val);
      const tObj = SHIELDCI_THEMES.find(t => t.id === val);
      showToast(`Enterprise default theme set to "${tObj ? tObj.name : val}". New sessions will inherit this theme.`, "success");
    }

    function toggleAmbientGlow(enabled) {
      if (enabled) {
        document.body.classList.remove('no-ambient-glow');
        localStorage.setItem('shieldci_glow_enabled', 'true');
        showToast('Ambient Cyber Glow enabled.', 'info');
      } else {
        document.body.classList.add('no-ambient-glow');
        localStorage.setItem('shieldci_glow_enabled', 'false');
        showToast('Ambient Cyber Glow disabled.', 'info');
      }
    }

    function toggleHighContrast(enabled) {
      if (enabled) {
        document.body.classList.add('high-contrast-text');
        localStorage.setItem('shieldci_contrast_enabled', 'true');
        showToast('High-Legibility Font Contrast enabled.', 'info');
      } else {
        document.body.classList.remove('high-contrast-text');
        localStorage.setItem('shieldci_contrast_enabled', 'false');
        showToast('Standard Font Contrast restored.', 'info');
      }
    }

    function initThemeState() {
      const savedTheme = localStorage.getItem('shieldci_theme') || localStorage.getItem('shieldci_platform_default_theme') || 'cyber-dark';
      applyTheme(savedTheme, false);

      if (localStorage.getItem('shieldci_glow_enabled') === 'false') {
        document.body.classList.add('no-ambient-glow');
        const glowBox = document.getElementById('settingGlowEffects');
        if (glowBox) glowBox.checked = false;
      }
      if (localStorage.getItem('shieldci_contrast_enabled') === 'true') {
        document.body.classList.add('high-contrast-text');
        const contrastBox = document.getElementById('settingFontContrast');
        if (contrastBox) contrastBox.checked = true;
      }
    }

    // ==========================================
    // SETTINGS SUBSYSTEM JAVASCRIPT
    // ==========================================
    let currentSettingsData = null;

    function switchSettingsSubTab(subTab) {
      const subTabs = ['gates', 'scanner', 'scoring', 'alerts', 'appearance', 'account'];
      subTabs.forEach(t => {
        const panel = document.getElementById(`subPanel-${t}`);
        const btn = document.getElementById(`subTab-${t}`);
        if (panel) panel.classList.add('hidden');
        if (btn) {
          btn.className = "px-4 py-2 rounded-xl text-xs font-semibold text-slate-400 hover:text-slate-200 transition-all flex items-center gap-2";
        }
      });

      const activePanel = document.getElementById(`subPanel-${subTab}`);
      const activeBtn = document.getElementById(`subTab-${subTab}`);
      if (activePanel) activePanel.classList.remove('hidden');
      if (activeBtn) {
        activeBtn.className = "px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2 bg-indigo-600 text-white shadow-md shadow-indigo-600/25";
      }

      if (subTab === 'account') {
        renderSettingsAccountView();
      } else if (subTab === 'appearance') {
        renderThemeGrid('adminThemeGrid', getActiveTheme());
      }
    }

    function syncPesSlider(val) {
      const numInput = document.getElementById('settingMaxPesNum');
      const badge = document.getElementById('settingPesDisplayBadge');
      if (numInput) numInput.value = val;
      if (badge) {
        badge.textContent = `${parseFloat(val).toFixed(1)} / 100`;
        if (val <= 30) {
          badge.className = "text-sm font-bold font-mono px-3 py-1 rounded-lg bg-emerald-500/20 text-emerald-300 border border-emerald-500/40";
        } else if (val <= 60) {
          badge.className = "text-sm font-bold font-mono px-3 py-1 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/40";
        } else {
          badge.className = "text-sm font-bold font-mono px-3 py-1 rounded-lg bg-rose-500/20 text-rose-300 border border-rose-500/40";
        }
      }
    }

    function syncPesInput(val) {
      val = Math.min(100, Math.max(0, parseFloat(val) || 0));
      const slider = document.getElementById('settingMaxPesSlider');
      if (slider) slider.value = val;
      syncPesSlider(val);
    }

    function syncEntropySlider(val) {
      const badge = document.getElementById('settingEntropyBadge');
      if (badge) badge.textContent = `${parseFloat(val).toFixed(1)} bits`;
    }

    async function loadSettings() {
      if (!currentUser || currentUser.role !== 'admin') {
        renderSettingsAccountView();
        return;
      }
      try {
        const res = await fetch('/api/settings', { headers: getAuthHeaders() });
        if (!res.ok) throw new Error("Failed to load settings");
        currentSettingsData = await res.json();

        // Populate fields
        const failSev = document.getElementById('settingFailSeverity');
        if (failSev) failSev.value = currentSettingsData.default_fail_severity || 'HIGH';

        const toxicCombo = document.getElementById('settingToxicComboFail');
        if (toxicCombo) toxicCombo.checked = currentSettingsData.auto_fail_on_toxic_combos !== false;

        const maxPes = currentSettingsData.default_max_pes !== undefined ? currentSettingsData.default_max_pes : 60.0;
        const pesSlider = document.getElementById('settingMaxPesSlider');
        if (pesSlider) pesSlider.value = maxPes;
        syncPesSlider(maxPes);

        const entropy = currentSettingsData.shannon_entropy_threshold !== undefined ? currentSettingsData.shannon_entropy_threshold : 4.4;
        const entropySlider = document.getElementById('settingEntropySlider');
        if (entropySlider) entropySlider.value = entropy;
        syncEntropySlider(entropy);

        const minToken = document.getElementById('settingMinTokenLength');
        if (minToken) minToken.value = currentSettingsData.min_token_length_for_entropy || 24;

        const ignoredDirs = document.getElementById('settingIgnoredDirs');
        if (ignoredDirs) {
          ignoredDirs.value = (currentSettingsData.ignored_directories || []).join(', ');
        }

        const ignoredExts = document.getElementById('settingIgnoredExts');
        if (ignoredExts) {
          ignoredExts.value = (currentSettingsData.ignored_extensions || []).join(', ');
        }

        const gitTimeout = document.getElementById('settingGitTimeout');
        if (gitTimeout) gitTimeout.value = currentSettingsData.git_timeout_seconds || 60;

        const maxUpload = document.getElementById('settingMaxUploadMb');
        if (maxUpload) maxUpload.value = currentSettingsData.max_upload_size_mb || 50;

        const wCrit = document.getElementById('settingWeightCritical');
        if (wCrit) wCrit.value = currentSettingsData.weight_critical !== undefined ? currentSettingsData.weight_critical : 25.0;

        const wHigh = document.getElementById('settingWeightHigh');
        if (wHigh) wHigh.value = currentSettingsData.weight_high !== undefined ? currentSettingsData.weight_high : 12.0;

        const wMed = document.getElementById('settingWeightMedium');
        if (wMed) wMed.value = currentSettingsData.weight_medium !== undefined ? currentSettingsData.weight_medium : 4.0;

        const wLow = document.getElementById('settingWeightLow');
        if (wLow) wLow.value = currentSettingsData.weight_low !== undefined ? currentSettingsData.weight_low : 1.0;

        const webhookEn = document.getElementById('settingWebhookEnabled');
        if (webhookEn) webhookEn.checked = !!currentSettingsData.webhook_enabled;

        const webhookUrl = document.getElementById('settingWebhookUrl');
        if (webhookUrl) webhookUrl.value = currentSettingsData.webhook_url || '';

        const webhookGate = document.getElementById('settingWebhookGateOnly');
        if (webhookGate) webhookGate.checked = currentSettingsData.notify_on_gate_failure_only !== false;

        renderSettingsAccountView();
      } catch (err) {
        showToast(`Could not load settings: ${err.message}`, "error");
      }
    }

    async function saveSettings() {
      const saveBtn = document.getElementById('saveSettingsBtn');
      const originalText = saveBtn ? saveBtn.innerHTML : "Save Changes";
      if (saveBtn) {
        saveBtn.disabled = true;
        saveBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Saving...`;
      }

      try {
        const ignoredDirsRaw = document.getElementById('settingIgnoredDirs')?.value || '';
        const ignoredDirs = ignoredDirsRaw.split(',').map(s => s.trim()).filter(Boolean);

        const ignoredExtsRaw = document.getElementById('settingIgnoredExts')?.value || '';
        const ignoredExts = ignoredExtsRaw.split(',').map(s => s.trim()).filter(Boolean);

        const payload = {
          default_fail_severity: document.getElementById('settingFailSeverity')?.value || 'HIGH',
          auto_fail_on_toxic_combos: document.getElementById('settingToxicComboFail')?.checked,
          default_max_pes: parseFloat(document.getElementById('settingMaxPesSlider')?.value) || 60.0,
          shannon_entropy_threshold: parseFloat(document.getElementById('settingEntropySlider')?.value) || 4.4,
          min_token_length_for_entropy: parseInt(document.getElementById('settingMinTokenLength')?.value) || 24,
          ignored_directories: ignoredDirs,
          ignored_extensions: ignoredExts,
          git_timeout_seconds: parseInt(document.getElementById('settingGitTimeout')?.value) || 60,
          max_upload_size_mb: parseInt(document.getElementById('settingMaxUploadMb')?.value) || 50,
          weight_critical: parseFloat(document.getElementById('settingWeightCritical')?.value) || 25.0,
          weight_high: parseFloat(document.getElementById('settingWeightHigh')?.value) || 12.0,
          weight_medium: parseFloat(document.getElementById('settingWeightMedium')?.value) || 4.0,
          weight_low: parseFloat(document.getElementById('settingWeightLow')?.value) || 1.0,
          webhook_enabled: document.getElementById('settingWebhookEnabled')?.checked || false,
          webhook_url: (document.getElementById('settingWebhookUrl')?.value || '').trim() || null,
          notify_on_gate_failure_only: document.getElementById('settingWebhookGateOnly')?.checked || false
        };

        const res = await fetch('/api/settings', {
          method: 'PUT',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify(payload)
        });

        if (!res.ok) {
          const errData = await res.json();
          throw new Error(errData.detail || "Failed to save settings");
        }

        currentSettingsData = await res.json();
        showToast("Settings saved successfully! Scanner engines updated.", "success");
      } catch (err) {
        showToast(`Save failed: ${err.message}`, "error");
      } finally {
        if (saveBtn) {
          saveBtn.disabled = false;
          saveBtn.innerHTML = originalText;
        }
      }
    }

    async function confirmResetSettings() {
      if (!confirm("Are you sure you want to restore factory default settings? Any custom gate thresholds and ignored directories will be reset.")) {
        return;
      }

      try {
        const res = await fetch('/api/settings/reset', {
          method: 'POST',
          headers: getAuthHeaders()
        });
        if (!res.ok) throw new Error("Failed to reset settings");
        currentSettingsData = await res.json();
        await loadSettings();
        showToast("Factory default settings restored.", "info");
      } catch (err) {
        showToast(`Reset failed: ${err.message}`, "error");
      }
    }

    async function sendTestWebhook() {
      const urlInput = document.getElementById('settingWebhookUrl');
      const testBtn = document.getElementById('testWebhookBtn');
      const resultBox = document.getElementById('testWebhookResult');
      const url = (urlInput?.value || '').trim();

      if (!url || !url.startsWith('http')) {
        showToast("Please enter a valid HTTP/HTTPS Webhook URL to test.", "warning");
        return;
      }

      const origText = testBtn.innerHTML;
      testBtn.disabled = true;
      testBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Testing...`;
      resultBox.className = "hidden";

      try {
        const res = await fetch('/api/settings/test-webhook', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ webhook_url: url })
        });

        const data = await res.json();
        resultBox.classList.remove('hidden');

        if (data.status === 'success') {
          resultBox.className = "text-xs mt-2 p-2.5 rounded-lg border bg-emerald-950/40 border-emerald-500/40 text-emerald-300 font-mono";
          resultBox.innerHTML = `<i class="fa-solid fa-circle-check text-emerald-400 mr-1.5"></i> ${escapeHtml(data.message)}`;
          showToast("Webhook ping succeeded!", "success");
        } else if (data.status === 'warning') {
          resultBox.className = "text-xs mt-2 p-2.5 rounded-lg border bg-amber-950/40 border-amber-500/40 text-amber-300 font-mono";
          resultBox.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-amber-400 mr-1.5"></i> ${escapeHtml(data.message)}`;
        } else {
          resultBox.className = "text-xs mt-2 p-2.5 rounded-lg border bg-rose-950/40 border-rose-500/40 text-rose-300 font-mono";
          resultBox.innerHTML = `<i class="fa-solid fa-circle-xmark text-rose-400 mr-1.5"></i> ${escapeHtml(data.message)}`;
        }
      } catch (err) {
        resultBox.classList.remove('hidden');
        resultBox.className = "text-xs mt-2 p-2.5 rounded-lg border bg-rose-950/40 border-rose-500/40 text-rose-300 font-mono";
        resultBox.innerHTML = `<i class="fa-solid fa-circle-xmark text-rose-400 mr-1.5"></i> Network error: ${escapeHtml(err.message)}`;
      } finally {
        testBtn.disabled = false;
        testBtn.innerHTML = origText;
      }
    }

    function renderSettingsAccountView() {
      const guestCard = document.getElementById('settingsGuestCard');
      const userCard = document.getElementById('settingsUserCard');
      const emailInput = document.getElementById('settingsUserEmail');
      const nameInput = document.getElementById('settingsUserFullName');
      const orgInput = document.getElementById('settingsUserOrg');
      const roleBadge = document.getElementById('settingsUserRoleBadge');
      const apiTokenInput = document.getElementById('settingsApiToken');

      if (currentUser) {
        if (guestCard) guestCard.classList.add('hidden');
        if (userCard) userCard.classList.remove('hidden');

        if (emailInput) emailInput.value = currentUser.email || '';
        if (nameInput) nameInput.value = currentUser.full_name || '';
        if (orgInput) orgInput.value = currentUser.organization || '';
        if (roleBadge) roleBadge.textContent = currentUser.role || 'developer';

        const domCard = document.getElementById('settingsUserDomainCard');
        const domText = document.getElementById('settingsUserDomainText');
        if (domCard && domText) {
          if (currentUser.role === 'developer') {
            domCard.classList.remove('hidden');
            const pref = currentUser.preferred_domain || 'domain_01';
            const domLabel = pref === 'domain_02' ? 'Domain 02: Web & API Perimeter' : (pref === 'domain_03' ? 'Domain 03: Database & Cloud Infrastructure' : 'Domain 01: Code Repository & CI/CD Security');
            domText.innerHTML = `<i class="fa-solid fa-star text-amber-400 mr-1.5"></i> ${escapeHtml(domLabel)}`;
          } else {
            domCard.classList.add('hidden');
          }
        }


        const token = getAuthToken();
        if (apiTokenInput) {
          apiTokenInput.value = token || "(No active bearer token)";
        }
      } else {
        if (guestCard) guestCard.classList.remove('hidden');
        if (userCard) userCard.classList.add('hidden');
      }
    }

    async function updateProfileSettings() {
      const name = document.getElementById('settingsUserFullName')?.value || '';
      const org = document.getElementById('settingsUserOrg')?.value || '';
      const btn = document.getElementById('updateProfileBtn');
      const origText = btn ? btn.innerHTML : "Update Profile";

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Updating...`;
      }

      try {
        const res = await fetch('/api/auth/profile', {
          method: 'PUT',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ full_name: name, organization: org })
        });

        const data = await res.json();
        if (!res.ok) {
          if (res.status === 401) {
            clearAuthState();
            openAuthModal('login');
            showToast("Your session expired. Please sign in again.", "warning");
            return;
          }
          throw new Error(data.detail || "Profile update failed");
        }

        currentUser = data;
        localStorage.setItem(AUTH_USER_KEY, JSON.stringify(data));
        updateAuthUI();
        renderSettingsAccountView();
        showToast("Profile updated successfully!", "success");
      } catch (err) {
        showToast(`Profile update failed: ${err.message}`, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = origText;
        }
      }
    }

    async function changePasswordSettings(event) {
      if (event && event.preventDefault) event.preventDefault();
      const current_password = document.getElementById('settingsCurrentPassword')?.value || '';
      const new_password = document.getElementById('settingsNewPassword')?.value || '';
      const btn = document.getElementById('changePasswordBtn');

      if (!current_password) {
        showToast("Please enter your current password.", "warning");
        return;
      }
      if (!new_password || new_password.length < 8) {
        showToast("New password must be at least 8 characters.", "warning");
        return;
      }

      const origText = btn ? btn.innerHTML : "Change Password";
      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Changing...`;
      }

      try {
        const res = await fetch('/api/auth/password', {
          method: 'PUT',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ current_password, new_password })
        });

        const data = await res.json();
        if (!res.ok) {
          if (res.status === 401) {
            clearAuthState();
            openAuthModal('login');
            showToast("Your session has expired. Please sign in again.", "warning");
            return;
          }
          throw new Error(data.detail || "Password change failed");
        }

        // Seamlessly update session with rotated token
        if (data.access_token) {
          setAuthState(data.access_token, data.user || currentUser);
        }

        document.getElementById('settingsCurrentPassword').value = '';
        document.getElementById('settingsNewPassword').value = '';
        showToast("Password updated successfully! Session updated.", "success");
      } catch (err) {
        showToast(`Password change failed: ${err.message}`, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = origText;
        }
      }
    }

    function toggleSettingsPassword(inputId, iconId) {
      const input = document.getElementById(inputId);
      const icon = document.getElementById(iconId);
      if (!input || !icon) return;
      if (input.type === 'password') {
        input.type = 'text';
        icon.className = 'fa-solid fa-eye-slash';
      } else {
        input.type = 'password';
        icon.className = 'fa-solid fa-eye';
      }
    }

    function copyApiToken() {
      const token = getAuthToken();
      if (!token) {
        showToast("Please sign in to generate and copy your API token.", "warning");
        return;
      }
      navigator.clipboard.writeText(token).then(() => {
        showToast("API Bearer token copied to clipboard!", "success");
      }).catch(() => {
        showToast("Failed to copy to clipboard.", "error");
      });
    }

    async function handleLogout() {
      try {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: getAuthHeaders()
        });
      } catch (e) { }
      clearAuthState();
      showToast("Signed out successfully.", "info");
    }

    // ==============================================================
    // Administrator Console & RBAC Delegation Logic
    // ==============================================================
    let adminUsersList = [];

    async function loadAdminUsers(showFeedback = false) {
      if (!currentUser || currentUser.role !== 'admin') {
        return;
      }

      const tbody = document.getElementById('adminUsersTableBody');
      const countBadge = document.getElementById('adminUserCountBadge');
      const statTotal = document.getElementById('adminStatTotalUsers');
      const statAdmins = document.getElementById('adminStatAdmins');
      const statDevs = document.getElementById('adminStatDevelopers');
      const statCurrent = document.getElementById('adminStatCurrentAdmin');
      const refreshBtn = document.getElementById('adminUsersRefreshBtn');
      const refreshIcon = document.getElementById('adminUsersRefreshIcon');

      if (refreshBtn) refreshBtn.disabled = true;
      if (refreshIcon) refreshIcon.classList.add('fa-spin');

      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-12 text-center text-slate-500"><i class="fa-solid fa-spinner fa-spin mr-2"></i> Querying system user directory...</td></tr>`;
      }

      if (statCurrent && currentUser) {
        statCurrent.textContent = currentUser.email;
      }

      try {
        const token = getAuthToken();
        const res = await fetch('/api/admin/users?limit=500', {
          headers: {
            'Authorization': `Bearer ${token}`
          },
          cache: 'no-store'
        });

        if (res.status === 401) {
          showToast("Session expired or authentication required. Please sign in again.", "error");
          clearAuthState();
          openAuthModal('login');
          return;
        }

        if (res.status === 403) {
          showToast("Access forbidden: Administrator privileges required.", "error");
          switchNavTab('domain1');
          return;
        }

        if (!res.ok) {
          throw new Error(`Failed to fetch users: HTTP ${res.status}`);
        }

        const data = await res.json();
        adminUsersList = data.users || [];

        const total = adminUsersList.length;
        const admins = adminUsersList.filter(u => u.role === 'admin').length;
        const devs = adminUsersList.filter(u => u.role === 'developer').length;

        if (countBadge) countBadge.textContent = `${total} Users`;
        if (statTotal) statTotal.textContent = total;
        if (statAdmins) statAdmins.textContent = admins;
        if (statDevs) statDevs.textContent = devs;

        filterAdminUsersTable();
        if (showFeedback) {
          showToast(`User directory refreshed (${total} ${total === 1 ? 'user' : 'users'}).`, "info");
        }
      } catch (err) {
        console.error("Failed to load admin users:", err);
        if (tbody) {
          tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-rose-400"><i class="fa-solid fa-circle-exclamation mr-2"></i> Failed to load directory: ${escapeHtml(err.message)}</td></tr>`;
        }
        if (showFeedback) {
          showToast(`Failed to refresh user directory: ${err.message}`, "error");
        }
      } finally {
        if (refreshBtn) refreshBtn.disabled = false;
        if (refreshIcon) refreshIcon.classList.remove('fa-spin');
      }
    }

    function renderAdminUsersTable(users) {
      const tbody = document.getElementById('adminUsersTableBody');
      if (!tbody) return;

      if (!users || users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-10 text-center text-slate-500 font-medium">No users found matching query.</td></tr>`;
        return;
      }

      tbody.innerHTML = '';
      users.forEach(u => {
        const isSelf = currentUser && (u.id === currentUser.id || u.email === currentUser.email);
        const role = u.role || 'developer';
        const prefDom = u.preferred_domain || 'domain_01';
        const initial = (u.full_name ? u.full_name[0] : (u.email ? u.email[0] : 'U')).toUpperCase();
        const joinedDate = u.created_at ? new Date(u.created_at).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : 'N/A';

        const tr = document.createElement('tr');
        tr.className = "hover:bg-surface-850/50 transition-colors";

        let roleBadge = `<span class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-500/10 text-sky-300 border border-sky-500/30 flex items-center gap-1.5 w-fit"><i class="fa-solid fa-code text-[10px]"></i> Developer</span>`;
        if (role === 'admin') {
          roleBadge = `<span class="px-2.5 py-1 rounded-full text-[11px] font-bold bg-amber-500/10 text-amber-300 border border-amber-500/30 flex items-center gap-1.5 w-fit"><i class="fa-solid fa-crown text-[10px]"></i> Admin</span>`;
        } else if (role === 'user') {
          roleBadge = `<span class="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 flex items-center gap-1.5 w-fit"><i class="fa-solid fa-user text-[10px]"></i> User</span>`;
        }

        let domainBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-mono bg-indigo-950/60 text-indigo-300 border border-indigo-500/30">💻 Domain 01: Code</span>`;
        if (prefDom === 'domain_02') {
          domainBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-mono bg-sky-950/60 text-sky-300 border border-sky-500/30">🌐 Domain 02: Web</span>`;
        } else if (prefDom === 'domain_03') {
          domainBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950/60 text-emerald-300 border border-emerald-500/30">🗄️ Domain 03: DB</span>`;
        }

        function escapeJs(str) {
          if (!str) return '';
          return String(str).replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/"/g, '&quot;');
        }

        const scanCount = typeof u.scan_count === 'number' ? u.scan_count : 0;
        const scanBadge = `
          <button data-sc-fn="openUserScansModal" data-sc-a0="${escapeHtml(u.id)}" data-sc-a1="${escapeHtml(u.email)}" data-sc-a2="${escapeHtml(u.full_name || '')}" data-sc-a3="${scanCount}" 
            class="px-2.5 py-1 rounded-lg text-xs font-mono font-semibold ${scanCount > 0 ? 'bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/30' : 'bg-slate-800/80 hover:bg-slate-800 text-slate-400 border border-slate-700/60'} transition flex items-center gap-1.5 cursor-pointer shadow-sm" title="Click to inspect all scans executed by this user">
            <i class="fa-solid fa-radar text-[10px] ${scanCount > 0 ? 'text-indigo-400 animate-pulse' : 'text-slate-500'}"></i>
            <span>${scanCount} ${scanCount === 1 ? 'scan' : 'scans'}</span>
            <i class="fa-solid fa-arrow-up-right-from-square text-[9px] text-slate-400"></i>
          </button>
        `;

        const mfaBadge = u.mfa_enabled ? `
          <span class="px-2.5 py-1 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 flex items-center gap-1 w-fit shadow-sm">
            <i class="fa-solid fa-shield-halved text-[10px]"></i> Active (TOTP)
          </span>
        ` : `
          <span class="px-2.5 py-1 rounded-full text-[10px] font-medium bg-slate-800/80 text-slate-400 border border-slate-700/60 flex items-center gap-1 w-fit">
            <i class="fa-solid fa-circle-xmark text-[10px] text-slate-500"></i> Disabled
          </span>
        `;

        let actionHtml = '';
        if (isSelf) {
          actionHtml = `<span class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/10 text-amber-300 border border-amber-500/30 text-xs font-mono font-semibold"><i class="fa-solid fa-crown text-[10px]"></i> You (Active Admin)</span>`;
        } else {
          actionHtml = `
            <div class="flex items-center justify-end gap-1.5 flex-wrap">
              <button data-sc-fn="openRoleDelegationModal" data-sc-a0="${escapeHtml(u.id)}" data-sc-a1="${escapeHtml(u.email)}" data-sc-a2="${escapeHtml(role)}" data-sc-a3="${escapeHtml(prefDom)}" data-sc-a4="${escapeHtml(u.full_name || '')}" class="px-2.5 py-1 rounded-lg text-xs font-semibold bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/40 transition flex items-center gap-1.5 shadow-sm cursor-pointer" title="Change Role & Domain Delegation">
                <i class="fa-solid fa-user-gear text-[10px]"></i> <span>Change Role</span>
              </button>
              ${u.mfa_enabled ? `
                <button data-sc-fn="promptResetUserMfa" data-sc-a0="${escapeHtml(u.id)}" data-sc-a1="${escapeHtml(u.email)}" class="px-2.5 py-1 rounded-lg text-xs font-semibold bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 hover:text-amber-200 border border-amber-500/30 transition flex items-center gap-1.5 shadow-sm cursor-pointer" title="Reset MFA (Revoke TOTP if locked out)">
                  <i class="fa-solid fa-key text-[10px]"></i> <span>Reset MFA</span>
                </button>
              ` : ''}
              <button data-sc-fn="deleteAdminUser" data-sc-a0="${escapeHtml(u.id)}" data-sc-a1="${escapeHtml(u.email)}" class="px-2.5 py-1 rounded-lg text-xs font-semibold bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 hover:text-rose-200 border border-rose-500/30 transition flex items-center gap-1.5 shadow-sm cursor-pointer" title="Permanently Delete User">
                <i class="fa-solid fa-trash-can text-[10px]"></i> <span>Delete</span>
              </button>
            </div>
          `;
        }

        tr.innerHTML = `
          <td class="px-5 py-3.5">
            <div class="flex items-center gap-3">
              <div class="w-8 h-8 rounded-xl ${role === 'admin' ? 'bg-gradient-to-tr from-amber-600 to-amber-400 text-slate-950' : (role === 'user' ? 'bg-gradient-to-tr from-emerald-600 to-teal-500 text-white' : 'bg-gradient-to-tr from-indigo-600 to-sky-500 text-white')} flex items-center justify-center font-bold text-xs shadow">
                ${escapeHtml(initial)}
              </div>
              <div>
                <div class="font-bold text-white flex items-center gap-1.5 flex-wrap">
                  <span>${escapeHtml(u.full_name || 'Anonymous User')}</span>
                  ${u.email_verified === false ? `<span class="px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">Unverified</span>` : ''}
                </div>
                <div class="text-xs text-slate-400 font-mono">${escapeHtml(u.email)}</div>
              </div>
            </div>
          </td>
          <td class="px-5 py-3.5 text-xs text-slate-300 font-medium">
            ${u.organization ? escapeHtml(u.organization) : '<span class="text-slate-500 italic">Personal</span>'}
          </td>
          <td class="px-5 py-3.5">
            ${roleBadge}
          </td>
          <td class="px-5 py-3.5">
            ${domainBadge}
          </td>
          <td class="px-5 py-3.5">
            ${scanBadge}
          </td>
          <td class="px-5 py-3.5">
            ${mfaBadge}
          </td>
          <td class="px-5 py-3.5 text-xs text-slate-400 font-mono">
            ${escapeHtml(joinedDate)}
          </td>
          <td class="px-5 py-3.5 text-right">
            ${actionHtml}
          </td>
        `;
        tbody.appendChild(tr);
      });
    }

    function filterAdminUsersTable() {
      const q = (document.getElementById('adminUserSearchInput')?.value || '').toLowerCase().trim();
      if (!q) {
        renderAdminUsersTable(adminUsersList);
        return;
      }
      const filtered = adminUsersList.filter(u =>
        (u.email && u.email.toLowerCase().includes(q)) ||
        (u.full_name && u.full_name.toLowerCase().includes(q)) ||
        (u.organization && u.organization.toLowerCase().includes(q)) ||
        (u.role && u.role.toLowerCase().includes(q))
      );
      renderAdminUsersTable(filtered);
    }

    async function changeUserRole(userId, newRole, userEmail) {
      const actionName = newRole === 'admin' ? 'promote to Administrator' : (newRole === 'user' ? 'change role to User' : 'change role to Developer');
      if (!confirm(`Are you sure you want to ${actionName} for user: ${userEmail}?`)) {
        return;
      }

      try {
        const token = getAuthToken();
        const res = await fetch(`/api/admin/users/${userId}/role`, {
          method: 'PUT',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ role: newRole })
        });

        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.detail || `Failed to update role (HTTP ${res.status})`);
        }

        const updated = await res.json();
        showToast(`User ${updated.email} is now an ${newRole.toUpperCase()}!`, "success");
        await loadAdminUsers();
        refreshDatabaseState();
      } catch (err) {
        console.error("Failed to update role:", err);
        showToast(err.message, "error");
      }
    }

    function openRoleDelegationModal(userId, userEmail, userRole, userDomain, userName) {
      const modal = document.getElementById('adminRoleDelegationModal');
      const alertBox = document.getElementById('adminDelegationAlert');
      if (alertBox) alertBox.classList.add('hidden');

      document.getElementById('delegateUserId').value = userId;
      document.getElementById('delegateUserName').textContent = userName || 'Anonymous User';
      document.getElementById('delegateUserEmail').textContent = userEmail;
      const initial = (userName ? userName[0] : (userEmail ? userEmail[0] : 'U')).toUpperCase();
      const avatar = document.getElementById('delegateUserAvatar');
      if (avatar) avatar.textContent = initial;

      const roleSelect = document.getElementById('delegateRoleSelect');
      if (roleSelect) roleSelect.value = userRole || 'developer';

      const domainSelect = document.getElementById('delegateDomainSelect');
      if (domainSelect) domainSelect.value = userDomain || 'domain_01';

      onDelegationRoleChange();
      if (modal) modal.classList.remove('hidden');
    }

    function closeRoleDelegationModal() {
      const modal = document.getElementById('adminRoleDelegationModal');
      if (modal) modal.classList.add('hidden');
    }

    function onDelegationRoleChange() {
      const role = document.getElementById('delegateRoleSelect')?.value || 'developer';
      const badge = document.getElementById('delegateRoleBadge');
      const domainSec = document.getElementById('delegateDomainSection');

      if (badge) {
        if (role === 'admin') {
          badge.textContent = "Platform Administrator";
          badge.className = "text-[10px] text-amber-400 font-mono font-semibold";
        } else if (role === 'developer') {
          badge.textContent = "Domain Isolated Developer";
          badge.className = "text-[10px] text-sky-400 font-mono font-semibold";
        } else {
          badge.textContent = "Standard User";
          badge.className = "text-[10px] text-emerald-400 font-mono font-semibold";
        }
      }

      if (domainSec) {
        if (role === 'admin') {
          domainSec.classList.add('opacity-50');
          const hint = document.getElementById('delegateDomainHint');
          if (hint) hint.innerHTML = '<i class="fa-solid fa-circle-info text-amber-400 mr-1"></i> Administrators possess global privileges across all domains.';
        } else {
          domainSec.classList.remove('opacity-50');
          const hint = document.getElementById('delegateDomainHint');
          if (hint) hint.innerHTML = '<i class="fa-solid fa-circle-info text-indigo-400 mr-1"></i> Developers are restricted to audits in their designated domain.';
        }
      }
    }

    async function handleRoleDelegationSubmit(event) {
      event.preventDefault();
      const userId = document.getElementById('delegateUserId').value;
      const role = document.getElementById('delegateRoleSelect').value;
      const preferred_domain = document.getElementById('delegateDomainSelect').value;
      const email = document.getElementById('delegateUserEmail').textContent;
      const btn = document.getElementById('delegateSubmitBtn');
      const alertBox = document.getElementById('adminDelegationAlert');
      if (alertBox) alertBox.classList.add('hidden');

      const origText = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Saving...`;

      try {
        const token = getAuthToken();
        const res = await fetch(`/api/admin/users/${userId}/role`, {
          method: 'PUT',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ role, preferred_domain })
        });

        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Failed to update delegation.");
        }

        closeRoleDelegationModal();
        showToast(`Role & Domain delegation updated for ${email}!`, "success");
        await loadAdminUsers();
        refreshDatabaseState();
      } catch (err) {
        if (alertBox) {
          alertBox.className = "p-3 rounded-xl text-xs bg-rose-500/10 border border-rose-500/30 text-rose-300 font-medium flex items-start gap-2.5";
          alertBox.innerHTML = `<i class="fa-solid fa-circle-exclamation mt-0.5"></i> <span>${escapeHtml(err.message)}</span>`;
          alertBox.classList.remove('hidden');
        } else {
          showToast(err.message, "error");
        }
      } finally {
        btn.disabled = false;
        btn.innerHTML = origText;
      }
    }

    async function deleteAdminUser(userId, userEmail) {
      if (!confirm(`Are you sure you want to permanently delete user "${userEmail}"?\n\nThis will permanently remove their credentials and associated schedules. This action cannot be undone.`)) {
        return;
      }

      try {
        const token = getAuthToken();
        const res = await fetch(`/api/admin/users/${userId}`, {
          method: 'DELETE',
          headers: {
            'Authorization': `Bearer ${token}`
          }
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.detail || `Failed to delete user (HTTP ${res.status})`);
        }

        showToast(`User "${userEmail}" has been permanently deleted.`, "success");
        await loadAdminUsers();
        refreshDatabaseState();
      } catch (err) {
        console.error("Failed to delete user:", err);
        showToast(err.message, "error");
      }
    }

    function openAdminCreateModal() {
      const modal = document.getElementById('adminCreateModal');
      const alertBox = document.getElementById('adminCreateAlert');
      if (alertBox) alertBox.classList.add('hidden');
      document.getElementById('adminCreateUserForm')?.reset();
      if (modal) modal.classList.remove('hidden');
    }

    function closeAdminCreateModal() {
      const modal = document.getElementById('adminCreateModal');
      if (modal) modal.classList.add('hidden');
    }

    async function handleAdminCreateUser(event) {
      event.preventDefault();
      const submitBtn = document.getElementById('adminCreateSubmitBtn');
      const alertBox = document.getElementById('adminCreateAlert');

      const fullName = document.getElementById('adminNewFullName').value.trim();
      const email = document.getElementById('adminNewEmail').value.trim();
      const org = document.getElementById('adminNewOrg').value.trim() || null;
      const role = document.querySelector('input[name="adminNewRole"]:checked')?.value || 'admin';
      const preferred_domain = document.getElementById('adminNewPreferredDomain')?.value || 'domain_01';
      const password = document.getElementById('adminNewPassword').value;

      if (!fullName || !email || !password) {
        if (alertBox) {
          alertBox.className = "p-3 rounded-xl text-xs flex items-start gap-2.5 bg-rose-500/10 text-rose-300 border border-rose-500/30";
          alertBox.textContent = "Please fill in all required fields.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      if (password.length < 8) {
        if (alertBox) {
          alertBox.className = "p-3 rounded-xl text-xs flex items-start gap-2.5 bg-rose-500/10 text-rose-300 border border-rose-500/30";
          alertBox.textContent = "Password must be at least 8 characters long.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      submitBtn.disabled = true;
      submitBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Provisioning...`;

      try {
        const token = getAuthToken();
        const res = await fetch('/api/admin/users', {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            full_name: fullName,
            email: email,
            organization: org,
            role: role,
            password: password
          })
        });

        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.detail || `HTTP ${res.status}: Failed to provision user`);
        }

        const newUser = await res.json();
        showToast(`Successfully created ${role.toUpperCase()} account for ${newUser.email}!`, "success");
        closeAdminCreateModal();
        await loadAdminUsers();
        refreshDatabaseState();
      } catch (err) {
        if (alertBox) {
          alertBox.className = "p-3 rounded-xl text-xs flex items-start gap-2.5 bg-rose-500/10 text-rose-300 border border-rose-500/30";
          alertBox.textContent = err.message;
          alertBox.classList.remove('hidden');
        }
        showToast(err.message, "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = `<i class="fa-solid fa-check mr-1"></i> Provision Account`;
      }
    }

    async function handleUserLoginSubmit(event) {
      event.preventDefault();
      const email = document.getElementById('userLoginEmail').value.trim();
      const password = document.getElementById('userLoginPassword').value;
      const btn = document.getElementById('userLoginBtn');
      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Signing In...`;

      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });

        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || "Authentication failed. Please check credentials.");
        }

        if (data.email_verification_required) {
          openEmailVerificationModal(email, data.verification_token, 'user', data, 'warning');
          return;
        }

        if (data.mfa_required) {
          openMfaChallengeModal(data.mfa_token, 'user', (verifyData) => {
            setAuthState(verifyData.access_token, verifyData.user);
            if (verifyData.user && verifyData.user.role === 'admin') {
              switchNavTab('admin');
              showToast(`Welcome Administrator ${verifyData.user.full_name || verifyData.user.email}! Console unlocked.`, "success");
            } else {
              switchNavTab('user');
            }
          });
          return;
        }

        setAuthState(data.access_token, data.user);
        if (data.user.role === 'admin') {
          switchNavTab('admin');
          showToast(`Welcome Administrator ${data.user.full_name || data.user.email}! Console unlocked.`, "success");
        } else {
          switchNavTab('user');
        }
      } catch (err) {
        showUserAuthAlert(err.message);
      } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-arrow-right-to-bracket"></i> Sign In to ShieldCI`;
      }
    }

    async function handleUserSignupSubmit(event) {
      event.preventDefault();
      const full_name = document.getElementById('userSignupName').value.trim() || null;
      const email = document.getElementById('userSignupEmail').value.trim();
      const password = document.getElementById('userSignupPassword').value;
      const role = document.getElementById('userSignupRole')?.value || 'developer';

      const btn = document.getElementById('userSignupBtn');
      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Creating Account...`;
      try {
        const res = await fetch('/api/auth/signup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password, full_name, role, preferred_domain: 'domain_01' })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Sign up failed");
        if (data.email_verification_required || !data.access_token) {
          openEmailVerificationModal(email, data.verification_token, 'user', data);
          return;
        }
        setAuthState(data.access_token, data.user);
        if (data.user.role === 'admin') {
          switchNavTab('admin');
          showToast(`Administrator account created! Welcome, ${data.user.full_name || data.user.email}.`, "success");
        } else {
          switchNavTab('user');
          showToast(`Welcome to ShieldCI, ${data.user.full_name || data.user.email}!`, "success");
        }
      } catch (err) {
        showUserAuthAlert(err.message);
      } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-user-plus"></i> Create ShieldCI Account`;
      }
    }

    function setUserTargetType(type) {
      currentUserTargetType = type;

      const types = ['repository', 'website', 'database'];
      types.forEach(t => {
        const btn = document.getElementById(`userTargetBtn-${t}`);
        if (btn) {
          if (t === type) {
            btn.className = "p-3.5 rounded-xl border-2 border-emerald-500 bg-emerald-950/20 text-white font-bold text-xs flex items-center gap-2.5 transition";
          } else {
            btn.className = "p-3.5 rounded-xl border-2 border-slate-800 hover:border-slate-700 bg-surface-900/70 text-slate-300 font-bold text-xs flex items-center gap-2.5 transition";
          }
        }
      });

      const label = document.getElementById('userTargetInputLabel');
      const input = document.getElementById('userTargetInput');
      const hint = document.getElementById('userTargetInputHint');
      if (type === 'repository') {
        if (label) label.innerHTML = `<i class="fa-solid fa-code-branch text-emerald-400"></i> Enter Git Repository URL:`;
        if (input) input.placeholder = "https://github.com/owner/repo.git";
        if (hint) hint.textContent = "Enter the HTTPS clone URL of your Git repository.";
      } else if (type === 'website') {
        if (label) label.innerHTML = `<i class="fa-solid fa-globe text-sky-400"></i> Enter Website or API Endpoint URL:`;
        if (input) input.placeholder = "https://app.company.com or https://api.service.io";
        if (hint) hint.textContent = "Enter the public URL of the website or API endpoint you wish to audit.";
      } else if (type === 'database') {
        if (label) label.innerHTML = `<i class="fa-solid fa-database text-indigo-400"></i> Enter Database Connection URL / Host:`;
        if (input) input.placeholder = "postgresql://user:pass@host:5432/app or redis://127.0.0.1:6379";
        if (hint) hint.textContent = "Enter the database connection URI or host:port to test for open ports and weak credentials.";
      }
    }

    function updateUserPortalUI() {
      const authCard = document.getElementById('userGuestAuthCard');
      const statusDiv = document.getElementById('userSectionAuthStatus');
      const pwCard = document.getElementById('userSectionPasswordCard');

      if (currentUser) {
        if (authCard) authCard.classList.add('hidden');
        if (pwCard) pwCard.classList.remove('hidden');
        if (statusDiv) {
          statusDiv.innerHTML = `
            <div class="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-surface-900 border border-slate-800 text-xs">
              <span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
              <span class="text-slate-300">Logged in: <b class="text-emerald-400">${escapeHtml(currentUser.full_name || currentUser.email)}</b> (${escapeHtml(currentUser.role)})</span>
              <button data-sc-click="h_9" class="ml-1.5 px-2.5 py-1 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 border border-indigo-500/30 text-xs font-semibold transition flex items-center gap-1.5" title="Change Account Password"><i class="fa-solid fa-key"></i> Password</button>
              <button data-sc-click="h_10" class="ml-1 text-slate-400 hover:text-rose-400 text-xs" title="Sign Out"><i class="fa-solid fa-right-from-bracket"></i></button>
            </div>
          `;
        }
      } else {
        if (authCard) authCard.classList.remove('hidden');
        if (pwCard) pwCard.classList.add('hidden');
        if (statusDiv) {
          statusDiv.innerHTML = `
            <div class="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-surface-900 border border-slate-800 text-xs text-slate-400">
              <span class="w-2 h-2 rounded-full bg-amber-400"></span>
              <span>Guest User Mode (Sign in below for personal history)</span>
            </div>
          `;
        }
      }

      // Synchronize theme grid in User Settings
      updateUserSettingsUI(false);
    }

    function updateUserSettingsUI(fetchMfa = false) {
      const guestPrompt = document.getElementById('userSettingsGuestPrompt');
      const mfaCard = document.getElementById('userSettingsMfaCard');
      const pwCard = document.getElementById('userSectionPasswordCard');
      const deleteCard = document.getElementById('userDeleteAccountCard');

      if (currentUser) {
        if (guestPrompt) guestPrompt.classList.add('hidden');
        if (mfaCard) mfaCard.classList.remove('hidden');
        if (pwCard) pwCard.classList.remove('hidden');
        if (deleteCard) deleteCard.classList.remove('hidden');
        if (fetchMfa) {
          loadUserMfa();
        }
      } else {
        if (guestPrompt) guestPrompt.classList.remove('hidden');
        if (mfaCard) mfaCard.classList.add('hidden');
        if (pwCard) pwCard.classList.add('hidden');
        if (deleteCard) deleteCard.classList.add('hidden');
      }

      updateThemeUI(getActiveTheme());
    }

    function togglePasswordVisibility(inputId, iconId) {
      const input = document.getElementById(inputId);
      const icon = document.getElementById(iconId);
      if (!input || !icon) return;
      if (input.type === 'password') {
        input.type = 'text';
        icon.className = 'fa-solid fa-eye-slash';
      } else {
        input.type = 'password';
        icon.className = 'fa-solid fa-eye';
      }
    }

    function openUserPasswordModal() {
      if (!currentUser) {
        showToast("Please sign in to change your password.", "warning");
        openAuthModal('login');
        return;
      }
      const cur = document.getElementById('userModalCurrentPw');
      const nw = document.getElementById('userModalNewPw');
      const cf = document.getElementById('userModalConfirmPw');
      const alert = document.getElementById('userPasswordModalAlert');
      if (cur) cur.value = '';
      if (nw) nw.value = '';
      if (cf) cf.value = '';
      if (alert) alert.classList.add('hidden');
      const modal = document.getElementById('userPasswordModal');
      if (modal) modal.classList.remove('hidden');
    }

    function closeUserPasswordModal() {
      const modal = document.getElementById('userPasswordModal');
      if (modal) modal.classList.add('hidden');
    }

    async function handleUserPasswordChangeSubmit(event) {
      if (event) event.preventDefault();
      const curInput = document.getElementById('userModalCurrentPw');
      const nwInput = document.getElementById('userModalNewPw');
      const cfInput = document.getElementById('userModalConfirmPw');
      const alertBox = document.getElementById('userPasswordModalAlert');
      const alertMsg = document.getElementById('userPasswordModalAlertMsg');
      const submitBtn = document.getElementById('userPasswordModalSubmitBtn');

      const current_password = curInput ? curInput.value : '';
      const new_password = nwInput ? nwInput.value : '';
      const confirm_password = cfInput ? cfInput.value : '';

      const showAlert = (msg) => {
        if (alertBox && alertMsg) {
          alertMsg.textContent = msg;
          alertBox.classList.remove('hidden');
        } else {
          showToast(msg, "warning");
        }
      };

      if (!current_password) {
        showAlert("Please enter your current password.");
        return;
      }
      if (!new_password || new_password.length < 8) {
        showAlert("New password must be at least 8 characters long.");
        return;
      }
      if (new_password !== confirm_password) {
        showAlert("New passwords do not match. Please verify.");
        return;
      }

      if (alertBox) alertBox.classList.add('hidden');

      const origText = submitBtn ? submitBtn.innerHTML : "Update Password";
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Updating...`;
      }

      try {
        const res = await fetch('/api/auth/password', {
          method: 'PUT',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ current_password, new_password })
        });

        const data = await res.json();
        if (!res.ok) {
          if (res.status === 401) {
            clearAuthState();
            closeUserPasswordModal();
            openAuthModal('login');
            showToast("Session expired. Please sign in again.", "warning");
            return;
          }
          throw new Error(data.detail || "Password change failed");
        }

        // Seamlessly update session with rotated token
        if (data.access_token) {
          setAuthState(data.access_token, data.user || currentUser);
        }

        closeUserPasswordModal();
        showToast("Password updated successfully! Session refreshed.", "success");
      } catch (err) {
        showAlert(err.message || "Failed to update password");
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = origText;
        }
      }
    }

    async function handleUserPortalPasswordSubmit(event) {
      if (event) event.preventDefault();
      const curInput = document.getElementById('userPortalCurrentPw');
      const nwInput = document.getElementById('userPortalNewPw');
      const cfInput = document.getElementById('userPortalConfirmPw');
      const submitBtn = document.getElementById('userPortalPwBtn');

      const current_password = curInput ? curInput.value : '';
      const new_password = nwInput ? nwInput.value : '';
      const confirm_password = cfInput ? cfInput.value : '';

      if (!current_password) {
        showToast("Please enter your current password.", "warning");
        return;
      }
      if (!new_password || new_password.length < 8) {
        showToast("New password must be at least 8 characters long.", "warning");
        return;
      }
      if (new_password !== confirm_password) {
        showToast("New passwords do not match. Please verify.", "warning");
        return;
      }

      const origText = submitBtn ? submitBtn.innerHTML : "Update Password";
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Updating...`;
      }

      try {
        const res = await fetch('/api/auth/password', {
          method: 'PUT',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ current_password, new_password })
        });

        const data = await res.json();
        if (!res.ok) {
          if (res.status === 401) {
            clearAuthState();
            openAuthModal('login');
            showToast("Session expired. Please sign in again.", "warning");
            return;
          }
          throw new Error(data.detail || "Password change failed");
        }

        // Seamlessly update session with rotated token
        if (data.access_token) {
          setAuthState(data.access_token, data.user || currentUser);
        }

        if (curInput) curInput.value = '';
        if (nwInput) nwInput.value = '';
        if (cfInput) cfInput.value = '';

        showToast("Password updated successfully! Session refreshed.", "success");
      } catch (err) {
        showToast(`Password update failed: ${err.message}`, "error");
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.innerHTML = origText;
        }
      }
    }

    async function executeUserScan() {
      const target = document.getElementById('userTargetInput').value.trim();
      if (!target) {
        showToast("Please enter a target URL or database connection URI.", "error");
        return;
      }

      const btn = document.getElementById('userScanBtn');
      const progressBox = document.getElementById('userScanProgressBox');
      const progressBar = document.getElementById('userScanProgressBar');
      const progressMsg = document.getElementById('userScanProgressMsg');

      btn.disabled = true;
      btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Auditing Target...`;
      progressBox.classList.remove('hidden');
      progressBar.style.width = '30%';
      progressMsg.textContent = `Analyzing ${currentUserTargetType} target: ${target}...`;

      try {
        const payload = {
          target: target,
          target_type: currentUserTargetType,
          repo_url: currentUserTargetType === 'repository' ? target : undefined,
          fail_on_severity: 'HIGH',
          max_allowed_pes: 60.0
        };

        progressBar.style.width = '60%';
        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify(payload)
        });

        if (!res.ok) {
          const errorMsg = await extractErrorMessage(res, "Scan request failed");
          throw new Error(errorMsg);
        }

        progressBar.style.width = '100%';
        const data = await res.json();
        currentUserScanData = data;
        renderUserResults(data);
        showToast("Audit completed! Full security findings loaded.", "success");
        fetchOverviewStats();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-bolt text-amber-300"></i> Run Security Scan`;
        setTimeout(() => { progressBox.classList.add('hidden'); }, 800);
      }
    }

    function renderUserResults(data) {
      const area = document.getElementById('userResultsArea');
      if (!area) return;
      area.classList.remove('hidden');

      const s = data.summary;
      document.getElementById('userResTargetName').textContent = data.repo_name || data.target_path || 'Audited Target';
      document.getElementById('userResTargetPath').textContent = data.target_path || data.repo_url || '-';
      document.getElementById('userResTypeBadge').textContent = (data.target_type || 'repository').toUpperCase();

      const pesElem = document.getElementById('userResPesScore');
      if (pesElem) {
        pesElem.textContent = s.pipeline_exposure_score;
        pesElem.className = s.pipeline_exposure_score > 50 ? "text-4xl font-black text-rose-500 font-mono" : "text-4xl font-black text-emerald-400 font-mono";
      }

      const gradeElem = document.getElementById('userResRiskGrade');
      if (gradeElem) {
        gradeElem.textContent = s.risk_grade;
        gradeElem.className = s.risk_grade === 'A' || s.risk_grade === 'B' ? "text-xs font-bold px-2.5 py-0.5 rounded-md bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 w-fit" : "text-xs font-bold px-2.5 py-0.5 rounded-md bg-rose-500/10 text-rose-400 border border-rose-500/30 w-fit";
      }

      const gateElem = document.getElementById('userResGateStatus');
      if (gateElem) {
        if (s.policy_passed) {
          gateElem.innerHTML = `<i class="fa-solid fa-circle-check text-emerald-400"></i> PASSED`;
          gateElem.className = "text-2xl font-black my-2 text-emerald-400 flex items-center gap-2";
        } else {
          gateElem.innerHTML = `<i class="fa-solid fa-circle-xmark text-rose-500"></i> BLOCKED`;
          gateElem.className = "text-2xl font-black my-2 text-rose-500 flex items-center gap-2";
        }
      }

      document.getElementById('userResTotalFindings').textContent = s.total_findings;
      document.getElementById('userResScanStats').textContent = `Audited in ${s.scan_duration_seconds}s`;
      document.getElementById('userResCritCount').textContent = s.critical_count;
      document.getElementById('userResHighCount').textContent = s.high_count;
      document.getElementById('userResMedCount').textContent = s.medium_count;
      document.getElementById('userResLowCount').textContent = s.low_count;
      document.getElementById('userFindingsCountBadge').textContent = `${(data.findings || []).length} findings`;

      const tbody = document.getElementById('userFindingsTableBody');
      tbody.innerHTML = '';

      if (!data.findings || data.findings.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="px-5 py-10 text-center text-slate-500 font-medium"><i class="fa-solid fa-shield-check text-emerald-400 text-xl block mb-2"></i> No security issues detected in this target!</td></tr>`;
        return;
      }

      data.findings.forEach(f => {
        let badgeStyle = "bg-rose-500/10 text-rose-400 border-rose-500/30";
        if (f.severity === "HIGH") badgeStyle = "bg-orange-500/10 text-orange-400 border-orange-500/30";
        if (f.severity === "MEDIUM") badgeStyle = "bg-yellow-500/10 text-yellow-400 border-yellow-500/30";
        if (f.severity === "LOW") badgeStyle = "bg-sky-500/10 text-sky-400 border-sky-500/30";

        const tr = document.createElement('tr');
        tr.className = "hover:bg-surface-850/50 transition-colors";
        tr.innerHTML = `
          <td class="px-4 py-3.5 align-top">
            <span class="px-2.5 py-1 text-[11px] font-bold rounded-lg border font-mono ${badgeStyle}">${escapeHtml(f.severity)}</span>
          </td>
          <td class="px-4 py-3.5 align-top text-xs text-slate-400 font-medium whitespace-nowrap">
            ${escapeHtml(f.category)}
          </td>
          <td class="px-4 py-3.5 align-top">
            <div class="font-bold text-white text-sm tracking-tight">${escapeHtml(f.title)}</div>
            <div class="text-xs text-slate-400 mt-1 font-mono flex items-center gap-1.5">
              <i class="fa-regular fa-compass text-emerald-400"></i> ${escapeHtml(f.file_path)}${f.line_number ? ` : Line ${escapeHtml(f.line_number)}` : ''}
            </div>
            ${f.snippet ? `<pre class="mt-2 p-2 bg-surface-950 rounded-lg text-xs text-rose-300 font-mono overflow-x-auto border border-slate-800">${escapeHtml(f.snippet)}</pre>` : ''}
          </td>
          <td class="px-4 py-3.5 align-top text-xs text-emerald-300">
            <div class="p-2.5 bg-emerald-950/20 border border-emerald-500/20 rounded-xl space-y-1">
              <div class="font-semibold text-slate-200 flex items-center gap-1.5"><i class="fa-solid fa-wrench text-emerald-400"></i> Remediation:</div>
              <p class="text-emerald-200 text-xs">${escapeHtml(f.remediation_advice)}</p>
            </div>
          </td>
        `;
        tbody.appendChild(tr);
      });

      area.scrollIntoView({ behavior: 'smooth' });
    }

    function exportUserScan(format) {
      if (!currentUserScanData || !currentUserScanData.scan_id) {
        showToast("Run a scan first to export results.", "error");
        return;
      }
      downloadAuthenticatedFile(`/api/scans/${currentUserScanData.scan_id}/export?format=${format}`, `shieldci_report.${format}`);
      showToast(`Downloading report in ${format.toUpperCase()} format...`, "success");
    }

    // ==============================================================
    // PLATFORM SHOWCASE & GUIDED DEMO TOUR CONTROLLERS
    // ==============================================================
    const SHOWCASE_COLLAPSED_KEY = 'shieldci_showcase_collapsed';
    let isShowcaseCollapsed = false;
    let currentTourSlide = 0;

    const tourSlidesData = [
      {
        vector: 'overview',
        badge: 'Universal Exposure Defense',
        title: 'Unified Tri-Vector Security & Exposure Management',
        desc: 'ShieldCI eliminates blind spots across all layers of modern cloud development. In seconds, audit source code repositories, CI/CD pipeline definitions, live websites/APIs, and exposed databases with actionable auto-fixes.',
        points: [
          'Tri-Vector coverage: Repositories & CI/CD, Web & API Perimeters, Databases & Cloud.',
          'Unified Pipeline Exposure Score (PES 0-100) and automated CI/CD Quality Gates.',
          '1-Click automated patch generation (.patch) and copy-paste remediation commands.'
        ],
        actionText: 'Next: Domain 01 (Code & CI/CD)',
        presetVector: null
      },
      {
        vector: 'domain1',
        badge: 'Domain 01: Code & CI/CD',
        title: 'Deep Secret Detection & CI/CD Pipeline Linter',
        desc: 'Detect hardcoded API credentials, private keys, and high-entropy secrets before they reach production. Audit GitHub Actions and GitLab CI workflows for unpinned actions, script injection sinks, and unauthorized privilege escalation.',
        points: [
          '50+ secret regex patterns + Shannon entropy mathematical randomness scoring.',
          'Automated audit of .github/workflows for pull_request_target and unpinned actions.',
          'Audit local directories, remote Git URLs with branches, or uploaded ZIP packages.'
        ],
        actionText: 'Launch Domain 01 Live Scan',
        presetVector: 'domain1'
      },
      {
        vector: 'domain2',
        badge: 'Domain 02: Web & API Perimeter',
        title: 'SSL/TLS Cryptography & Perimeter Security Headers',
        desc: 'Examine external web applications, microservices, and REST APIs. Evaluate SSL certificate expiry and cipher suites, grade critical HTTP security headers (HSTS, CSP, X-Frame-Options), and uncover exposed configuration files.',
        points: [
          'Real-time SSL/TLS certificate validation, expiry countdown, and cipher evaluation.',
          'Instant scoring of HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and CORS.',
          'Probing of exposed sensitive routes (/.env, /.git, /swagger.json, /debug/vars).'
        ],
        actionText: 'Launch Domain 02 Live Scan',
        presetVector: 'domain2'
      },
      {
        vector: 'domain3',
        badge: 'Domain 03: Database & Cloud',
        title: 'Database Infrastructure & In-Transit Encryption Radar',
        desc: 'Audit PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, MSSQL, and RabbitMQ safely without risk of data loss. Flag publicly reachable ports, unauthenticated instances, weak passwords, and unencrypted transport streams.',
        points: [
          'Multi-engine discovery with safe protocol pinging (zero data modification).',
          'Detects unauthenticated services (e.g. open Redis, MongoDB without auth).',
          'Enforces in-transit SSL/TLS encryption requirements across all database connections.'
        ],
        actionText: 'Launch Domain 03 Live Scan',
        presetVector: 'domain3'
      },
      {
        vector: 'remediation',
        badge: 'Self-Healing & Scheduling',
        title: '1-Click Auto-Fixes & Background Continuous Monitoring',
        desc: 'ShieldCI does not just report issues—it automatically generates ready-to-apply diff patches (.patch) and remediation configurations. Set continuous recurring background scans with instant notifications sent to Slack, Discord, and Webhooks.',
        points: [
          'Instant 1-click self-healing patch downloads (git apply shieldci-remediation.patch).',
          'Customizable CI/CD Quality Gate policies (Fail on Critical/High or PES Threshold).',
          'Continuous scheduled background audits with Discord and Slack webhook alerts.'
        ],
        actionText: 'Explore User Portal & Schedules',
        presetVector: 'portal'
      }
    ];

    function toggleShowcaseView() {
      const body = document.getElementById('showcaseContentBody');
      const icon = document.getElementById('showcaseToggleIcon');
      const text = document.getElementById('showcaseToggleText');
      if (!body) return;

      isShowcaseCollapsed = !isShowcaseCollapsed;
      localStorage.setItem(SHOWCASE_COLLAPSED_KEY, isShowcaseCollapsed ? 'true' : 'false');

      if (isShowcaseCollapsed) {
        body.classList.add('hidden');
        if (icon) icon.className = "fa-solid fa-chevron-down";
        if (text) text.textContent = "Expand Details";
      } else {
        body.classList.remove('hidden');
        if (icon) icon.className = "fa-solid fa-chevron-up";
        if (text) text.textContent = "Minimize";
      }
    }

    function initShowcaseState() {
      const saved = localStorage.getItem(SHOWCASE_COLLAPSED_KEY);
      if (saved === 'true') {
        const body = document.getElementById('showcaseContentBody');
        const icon = document.getElementById('showcaseToggleIcon');
        const text = document.getElementById('showcaseToggleText');
        if (body) body.classList.add('hidden');
        if (icon) icon.className = "fa-solid fa-chevron-down";
        if (text) text.textContent = "Expand Details";
        isShowcaseCollapsed = true;
      }
    }

    function switchShowcaseTab(vector) {
      const tabs = ['all', 'domain1', 'domain2', 'domain3', 'remediation'];
      const cards = ['domain1', 'domain2', 'domain3', 'remediation'];

      tabs.forEach(t => {
        const btn = document.getElementById(`showcaseTab-${t}`);
        if (btn) {
          if (t === vector) {
            btn.className = "showcase-tab-btn px-3.5 py-1.5 rounded-lg text-xs font-bold bg-indigo-600 text-white shadow-sm transition flex items-center gap-1.5 whitespace-nowrap cursor-pointer";
          } else {
            btn.className = "showcase-tab-btn px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 transition flex items-center gap-1.5 whitespace-nowrap cursor-pointer";
          }
        }
      });

      cards.forEach(c => {
        const cardEl = document.getElementById(`showcaseCard-${c}`);
        if (cardEl) {
          if (vector === 'all' || vector === c) {
            cardEl.classList.remove('hidden');
          } else {
            cardEl.classList.add('hidden');
          }
        }
      });
    }

    function launchVectorPreset(vector) {
      if (vector === 'domain1') {
        switchNavTab('domain1');
        applyPreset('repo-github');
        executeScan('repository');
      } else if (vector === 'domain2') {
        switchNavTab('domain2');
        applyPreset('web-example');
        executeScan('website');
      } else if (vector === 'domain3') {
        switchNavTab('domain3');
        applyPreset('db-redis');
        executeScan('database');
      } else if (vector === 'portal') {
        switchNavTab('portal');
      }
      showToast(`Switched to ${vector.toUpperCase()} workspace and loaded demo preset!`, "success");
    }

    function openShowcaseTourModal(initialSlideIndex = 0) {
      const modal = document.getElementById('showcaseTourModal');
      if (!modal) return;
      modal.classList.remove('hidden');
      showTourSlide(initialSlideIndex);
    }

    function closeShowcaseTourModal() {
      const modal = document.getElementById('showcaseTourModal');
      if (modal) modal.classList.add('hidden');
    }

    function showTourSlide(index) {
      if (index < 0) index = 0;
      if (index >= tourSlidesData.length) index = tourSlidesData.length - 1;
      currentTourSlide = index;

      const slide = tourSlidesData[index];
      const badgeEl = document.getElementById('tourSlideBadge');
      const titleEl = document.getElementById('tourSlideTitle');
      const descEl = document.getElementById('tourSlideDesc');
      const pointsList = document.getElementById('tourSlidePoints');
      const stepIndicator = document.getElementById('tourStepIndicator');
      const visualContainer = document.getElementById('tourVisualPreview');
      const nextBtn = document.getElementById('tourNextBtn');
      const prevBtn = document.getElementById('tourPrevBtn');
      const tryLiveBtn = document.getElementById('tourTryLiveBtn');

      if (badgeEl) badgeEl.textContent = slide.badge;
      if (titleEl) titleEl.textContent = slide.title;
      if (descEl) descEl.textContent = slide.desc;
      if (stepIndicator) stepIndicator.textContent = `Step ${index + 1} of ${tourSlidesData.length}`;

      if (pointsList) {
        pointsList.innerHTML = slide.points.map(pt => `
          <li class="flex items-start gap-2.5 text-xs text-slate-300">
            <i class="fa-solid fa-circle-check text-emerald-400 mt-0.5 text-[11px]"></i>
            <span>${pt}</span>
          </li>
        `).join('');
      }

      // Render Visual Demo Preview in Tour Modal
      if (visualContainer) {
        if (slide.vector === 'domain1') {
          visualContainer.innerHTML = `
            <div class="rounded-2xl overflow-hidden border border-indigo-500/40 bg-[#060813] font-mono text-xs shadow-2xl p-4 space-y-3">
              <div class="flex items-center justify-between text-[11px] text-slate-400 border-b border-slate-800 pb-2">
                <span class="text-indigo-400 font-bold"><i class="fa-solid fa-code-branch mr-1"></i> Domain 01: Codebase &amp; CI/CD Scanner</span>
                <span class="text-rose-400 font-bold bg-rose-500/10 px-2 py-0.5 rounded border border-rose-500/30">PES: 78 (BLOCKED)</span>
              </div>
              <div class="p-2.5 rounded-xl bg-rose-950/30 border border-rose-500/30">
                <div class="text-rose-300 font-bold text-[11px]"><i class="fa-solid fa-key mr-1"></i> AWS IAM Secret Access Key Exposed</div>
                <div class="text-slate-400 text-[10px] mt-1 font-mono">Line 14: <code class="text-rose-400 line-through">AKIA****[REVOKED]</code> &rarr; <code class="text-emerald-400">os.getenv("AWS_SECRET_KEY")</code> (GitHub Secrets / Vault)</div>
              </div>
              <div class="p-2.5 rounded-xl bg-orange-950/30 border border-orange-500/30">
                <div class="text-orange-300 font-bold text-[11px]"><i class="fa-solid fa-shield-virus mr-1"></i> CI/CD Workflow Script Injection Flaw</div>
                <div class="text-slate-400 text-[10px] mt-1 font-mono">.github/workflows/build.yml: uses <code class="text-orange-300">pull_request_target</code></div>
              </div>
            </div>
          `;
        } else if (slide.vector === 'domain2') {
          visualContainer.innerHTML = `
            <div class="rounded-2xl overflow-hidden border border-sky-500/40 bg-[#060813] font-mono text-xs shadow-2xl p-4 space-y-3">
              <div class="flex items-center justify-between text-[11px] text-slate-400 border-b border-slate-800 pb-2">
                <span class="text-sky-400 font-bold"><i class="fa-solid fa-globe mr-1"></i> Domain 02: Web &amp; API Perimeter Inspector</span>
                <span class="text-emerald-400 font-bold bg-emerald-500/10 px-2 py-0.5 rounded border border-emerald-500/30">TLS 1.3 Valid</span>
              </div>
              <div class="p-2.5 rounded-xl bg-emerald-950/30 border border-emerald-500/30">
                <div class="text-emerald-300 font-bold text-[11px]"><i class="fa-solid fa-certificate mr-1"></i> Let's Encrypt SSL/TLS Certificate</div>
                <div class="text-slate-400 text-[10px] mt-1">Expiry: <b>248 days remaining</b> &bull; Cipher: TLS_AES_256_GCM</div>
              </div>
              <div class="p-2.5 rounded-xl bg-orange-950/30 border border-orange-500/30">
                <div class="text-orange-300 font-bold text-[11px]"><i class="fa-solid fa-radar mr-1"></i> Exposed Internal Swagger API Docs</div>
                <div class="text-slate-400 text-[10px] mt-1">GET /swagger.json &rarr; <b>HTTP 200 (Publicly Exposed Schema)</b></div>
              </div>
            </div>
          `;
        } else if (slide.vector === 'domain3') {
          visualContainer.innerHTML = `
            <div class="rounded-2xl overflow-hidden border border-emerald-500/40 bg-[#060813] font-mono text-xs shadow-2xl p-4 space-y-3">
              <div class="flex items-center justify-between text-[11px] text-slate-400 border-b border-slate-800 pb-2">
                <span class="text-emerald-400 font-bold"><i class="fa-solid fa-database mr-1"></i> Domain 03: Database &amp; Cloud Exposure</span>
                <span class="text-rose-400 font-bold bg-rose-500/10 px-2 py-0.5 rounded border border-rose-500/30">Open Database</span>
              </div>
              <div class="p-2.5 rounded-xl bg-rose-950/30 border border-rose-500/30">
                <div class="text-rose-300 font-bold text-[11px]"><i class="fa-solid fa-bolt mr-1"></i> Redis Instance Exposed Without Authentication</div>
                <div class="text-slate-400 text-[10px] mt-1">Host: 127.0.0.1:6379 &bull; Responded to PING without password</div>
              </div>
              <div class="p-2.5 rounded-xl bg-orange-950/30 border border-orange-500/30">
                <div class="text-orange-300 font-bold text-[11px]"><i class="fa-solid fa-lock-open mr-1"></i> In-Transit Encryption Disabled</div>
                <div class="text-slate-400 text-[10px] mt-1">PostgreSQL connection missing SSL mode requirement</div>
              </div>
            </div>
          `;
        } else if (slide.vector === 'remediation') {
          visualContainer.innerHTML = `
            <div class="rounded-2xl overflow-hidden border border-purple-500/40 bg-[#060813] font-mono text-xs shadow-2xl p-4 space-y-3">
              <div class="flex items-center justify-between text-[11px] text-slate-400 border-b border-slate-800 pb-2">
                <span class="text-purple-400 font-bold"><i class="fa-solid fa-wand-magic-sparkles mr-1"></i> 1-Click Self-Healing &amp; Auto-Fix Patch</span>
                <span class="text-amber-300 font-bold bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/30">Auto Patch Ready</span>
              </div>
              <div class="p-2.5 rounded-xl bg-surface-900 border border-slate-800 text-[10px] space-y-1">
                <div class="text-rose-400">- uses: actions/checkout@v2</div>
                <div class="text-emerald-300">+ uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1</div>
                <div class="text-rose-400">- GITHUB_TOKEN: ghp_9381k2js91823jasd9</div>
                <div class="text-emerald-300">+ GITHUB_TOKEN: \${{ secrets.GH_PAT_TOKEN }}</div>
              </div>
              <div class="text-[10px] text-slate-400 font-mono text-center">Apply with: <code class="text-indigo-300">git apply shieldci-remediation.patch</code></div>
            </div>
          `;
        } else {
          visualContainer.innerHTML = `
            <div class="rounded-2xl overflow-hidden border border-indigo-500/40 bg-gradient-to-br from-indigo-950/40 via-surface-950 to-surface-900 p-6 text-center space-y-4 shadow-2xl">
              <div class="w-16 h-16 rounded-2xl bg-gradient-to-tr from-indigo-600 to-sky-400 flex items-center justify-center text-3xl font-black text-white mx-auto shadow-lg shadow-indigo-600/30">
                <i class="fa-solid fa-shield-halved"></i>
              </div>
              <div class="space-y-1">
                <h4 class="text-lg font-bold text-white">ShieldCI v2.0 Tri-Vector Engine</h4>
                <p class="text-xs text-slate-300">Complete Exposure Defense Across Your Entire Infrastructure</p>
              </div>
              <div class="grid grid-cols-3 gap-2 pt-2 text-[11px] font-mono">
                <div class="p-2 rounded-xl bg-surface-900/90 border border-indigo-500/30 text-indigo-300">
                  <i class="fa-solid fa-code-branch text-base mb-1 block"></i> Domain 01
                </div>
                <div class="p-2 rounded-xl bg-surface-900/90 border border-sky-500/30 text-sky-300">
                  <i class="fa-solid fa-globe text-base mb-1 block"></i> Domain 02
                </div>
                <div class="p-2 rounded-xl bg-surface-900/90 border border-emerald-500/30 text-emerald-300">
                  <i class="fa-solid fa-database text-base mb-1 block"></i> Domain 03
                </div>
              </div>
            </div>
          `;
        }
      }

      if (prevBtn) {
        if (index === 0) {
          prevBtn.classList.add('opacity-40', 'pointer-events-none');
        } else {
          prevBtn.classList.remove('opacity-40', 'pointer-events-none');
        }
      }

      if (nextBtn) {
        if (index === tourSlidesData.length - 1) {
          nextBtn.innerHTML = `<span>Finish Tour</span> <i class="fa-solid fa-check ml-1"></i>`;
        } else {
          nextBtn.innerHTML = `<span>Next</span> <i class="fa-solid fa-arrow-right ml-1"></i>`;
        }
      }

      if (tryLiveBtn) {
        if (slide.presetVector) {
          tryLiveBtn.classList.remove('hidden');
          tryLiveBtn.onclick = () => {
            closeShowcaseTourModal();
            launchVectorPreset(slide.presetVector);
          };
        } else {
          tryLiveBtn.classList.add('hidden');
        }
      }

      // Update dots indicator
      const dotsContainer = document.getElementById('tourDotsContainer');
      if (dotsContainer) {
        dotsContainer.innerHTML = tourSlidesData.map((_, i) => `
          <button data-sc-fn="showTourSlide" data-sc-a0="${i}" class="w-2.5 h-2.5 rounded-full transition-all cursor-pointer ${i === index ? 'bg-indigo-500 w-6' : 'bg-slate-700 hover:bg-slate-600'}"></button>
        `).join('');
      }
    }

    function nextTourSlide() {
      if (currentTourSlide >= tourSlidesData.length - 1) {
        closeShowcaseTourModal();
      } else {
        showTourSlide(currentTourSlide + 1);
      }
    }

    function prevTourSlide() {
      if (currentTourSlide > 0) {
        showTourSlide(currentTourSlide - 1);
      }
    }

    // ==============================================================
    // Multi-Factor Authentication (MFA / 2FA) & User Scans Inspector
    // ==============================================================
    let activeMfaScope = 'admin';
    let currentMfaSetupSecret = null;
    let currentMfaRecoveryCodes = [];
    let mfaChallengeCallback = null;
    let mfaChallengeToken = null;
    let activeInspectedUserId = null;
    let activeRecoveryCodesList = [];
    let isRecoveryCodeMode = false;

    function getMfaApiPrefix(scope = activeMfaScope) {
      return scope === 'admin' ? '/api/admin/mfa' : '/api/auth/mfa';
    }

    function renderMfaStatusCard({ badge, detailsBox, actionRow, data, scope, handlers }) {
      const isMandated = (scope === 'admin' || (currentUser && currentUser.role === 'admin'))
        ? Boolean(data.enforce_admin_mfa || data.enforce_all_users_mfa)
        : Boolean(data.enforce_all_users_mfa);

      if (badge) {
        if (data.mfa_enabled) {
          badge.className = "px-3 py-1 rounded-full text-xs font-bold font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 flex items-center gap-1.5 shadow-sm";
          badge.innerHTML = `<i class="fa-solid fa-shield-halved text-emerald-400"></i> Active &amp; Protected`;
        } else if (isMandated) {
          badge.className = "px-3 py-1 rounded-full text-xs font-bold font-mono bg-rose-500/10 text-rose-300 border border-rose-500/30 flex items-center gap-1.5 shadow-sm";
          badge.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-rose-400"></i> Enrollment Required`;
        } else {
          badge.className = "px-3 py-1 rounded-full text-xs font-bold font-mono bg-amber-500/10 text-amber-300 border border-amber-500/30 flex items-center gap-1.5 shadow-sm";
          badge.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-amber-400"></i> Inactive (Recommended)`;
        }
      }

      if (detailsBox) {
        if (data.mfa_enabled) {
          detailsBox.innerHTML = `
            <div class="space-y-3">
              <div class="flex items-center justify-between text-xs pb-2.5 border-b border-slate-800">
                <span class="text-slate-400">Primary Method:</span>
                <span class="font-mono text-white font-semibold flex items-center gap-1.5">
                  <i class="fa-solid fa-mobile-screen-button text-indigo-400"></i> Authenticator App (Time-Based TOTP)
                </span>
              </div>
              <div class="flex items-center justify-between text-xs pb-2.5 border-b border-slate-800">
                <span class="text-slate-400">Security Standard:</span>
                <span class="font-mono text-slate-300">RFC 6238 (HMAC-SHA1, 30s interval, 6 digits)</span>
              </div>
              <div class="flex items-center justify-between text-xs">
                <span class="text-slate-400">Emergency Backup Codes:</span>
                <span class="font-mono font-bold ${data.recovery_codes_remaining > 0 ? 'text-emerald-400' : 'text-rose-400'}">
                  ${data.recovery_codes_remaining} valid codes remaining
                </span>
              </div>
            </div>
          `;
        } else {
          const msg = scope === 'admin'
            ? "Your administrator account is currently unprotected by secondary two-factor verification. Any compromised credentials would grant direct entry to the management console."
            : "Add an extra layer of protection to your ShieldCI account using an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password).";
          detailsBox.innerHTML = `
            <div class="text-xs text-slate-400 space-y-2">
              <p class="leading-relaxed">${escapeHtml(msg)}</p>
              <div class="flex items-center gap-2 ${isMandated ? 'text-rose-400' : 'text-amber-400'} font-medium">
                <i class="fa-solid fa-circle-info text-[11px]"></i>
                <span>${isMandated ? 'Platform security policy requires you to enable 2FA.' : 'Setup takes less than 60 seconds with any free authenticator app.'}</span>
              </div>
            </div>
          `;
        }
      }

      if (actionRow) {
        if (data.mfa_enabled) {
          const disableControl = isMandated
            ? `<span class="px-3 py-1.5 rounded-xl text-[11px] font-mono bg-slate-800 text-slate-400 border border-slate-700" title="Enforced by platform security policy"><i class="fa-solid fa-lock text-amber-400 mr-1"></i> Required by Policy</span>`
            : `<button type="button" data-sc-click="${handlers.disable}" class="px-4 py-2 rounded-xl text-xs font-semibold bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 transition flex items-center gap-1.5 shadow-sm cursor-pointer">
                <i class="fa-solid fa-power-off text-rose-400"></i> <span>Disable 2FA</span>
               </button>`;
          actionRow.innerHTML = `
            <div class="flex items-center gap-2">
              <button type="button" data-sc-click="${handlers.recovery}" class="px-4 py-2 rounded-xl text-xs font-semibold bg-surface-850 hover:bg-surface-800 text-slate-200 border border-slate-700/80 transition flex items-center gap-1.5 shadow-sm cursor-pointer">
                <i class="fa-solid fa-key text-indigo-400"></i> <span>Manage Emergency Recovery Codes</span>
              </button>
            </div>
            ${disableControl}
          `;
        } else {
          actionRow.innerHTML = `
            <div></div>
            <button type="button" data-sc-click="${handlers.setup}" class="px-5 py-2.5 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-emerald-600 via-teal-600 to-indigo-600 hover:from-emerald-500 hover:to-indigo-500 shadow-lg shadow-emerald-600/25 border border-emerald-400/30 transition flex items-center gap-2 cursor-pointer">
              <i class="fa-solid fa-qrcode text-white"></i> <span>Configure Two-Factor Authentication Now</span>
            </button>
          `;
        }
      }
    }

    async function loadUserMfa() {
      const badge = document.getElementById('userMfaBadge');
      const detailsBox = document.getElementById('userMfaDetailsBox');
      const actionRow = document.getElementById('userMfaActionRow');
      const token = getAuthToken();
      if (!token) return;

      try {
        const res = await fetch('/api/auth/mfa/status', {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        if (!res.ok) {
          throw new Error(`Failed to load MFA status: HTTP ${res.status}`);
        }
        const data = await res.json();

        if (currentUser && typeof data.mfa_enabled === 'boolean') {
          currentUser.mfa_enabled = data.mfa_enabled;
          localStorage.setItem(AUTH_USER_KEY, JSON.stringify(currentUser));
        }

        renderMfaStatusCard({
          badge,
          detailsBox,
          actionRow,
          data,
          scope: 'user',
          handlers: { setup: 'h_214', recovery: 'h_215', disable: 'h_216' }
        });
      } catch (err) {
        console.error("Failed to load user MFA status:", err);
        if (detailsBox) {
          detailsBox.innerHTML = `<span class="text-rose-400"><i class="fa-solid fa-circle-exclamation mr-1"></i> ${escapeHtml(err.message || "Unable to fetch MFA status.")}</span>`;
        }
      }
    }

    async function loadAdminMfa() {
      const badge = document.getElementById('adminMfaBadge');
      const detailsBox = document.getElementById('adminMfaDetailsBox');
      const actionRow = document.getElementById('adminMfaActionRow');
      const token = getAuthToken();
      if (!token) return;

      try {
        const res = await fetch('/api/admin/mfa/status', {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        if (!res.ok) {
          throw new Error(`Failed to load MFA status: HTTP ${res.status}`);
        }
        const data = await res.json();

        renderMfaStatusCard({
          badge,
          detailsBox,
          actionRow,
          data,
          scope: 'admin',
          handlers: { setup: 'h_205', recovery: 'h_203', disable: 'h_204' }
        });

        // Update policy toggles
        const chkAdmin = document.getElementById('policyEnforceAdminMfa');
        const chkAll = document.getElementById('policyEnforceAllMfa');
        if (chkAdmin) chkAdmin.checked = !!data.enforce_admin_mfa;
        if (chkAll) chkAll.checked = !!data.enforce_all_users_mfa;

        // Update metrics
        const totalUsers = data.total_users_count ?? data.metrics?.total_users ?? 0;
        const enrolledUsers = data.total_users_enrolled ?? data.metrics?.enrolled_users ?? 0;
        const adoptionPct = data.adoption_percentage ?? data.metrics?.adoption_percentage ?? 0;

        const mTotal = document.getElementById('mfaMetricTotalUsers');
        const mEnrolled = document.getElementById('mfaMetricEnrolledUsers');
        const mPct = document.getElementById('mfaMetricAdoptionPct');
        const mFill = document.getElementById('mfaProgressBarFill');
        const mLabel = document.getElementById('mfaProgressBarLabel');

        if (mTotal) mTotal.textContent = totalUsers;
        if (mEnrolled) mEnrolled.textContent = enrolledUsers;
        const pct = `${adoptionPct}%`;
        if (mPct) mPct.textContent = pct;
        if (mLabel) mLabel.textContent = pct;
        if (mFill) mFill.style.width = pct;

      } catch (err) {
        console.error("Failed to load admin MFA status:", err);
      }
    }

    async function saveAdminMfaPolicy() {
      const btn = document.getElementById('saveMfaPolicyBtn');
      const token = getAuthToken();
      if (!token) return;

      const enforce_admin_mfa = document.getElementById('policyEnforceAdminMfa')?.checked || false;
      const enforce_all_users_mfa = document.getElementById('policyEnforceAllMfa')?.checked || false;

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Saving...`;
      }

      try {
        const res = await fetch('/api/admin/mfa/policy', {
          method: 'PUT',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ enforce_admin_mfa, enforce_all_users_mfa })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Failed to update MFA policy"));
        showToast("Platform MFA governance policy updated successfully!", "success");
        loadAdminMfa();
      } catch (err) {
        showToast(`Policy save error: ${err.message}`, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = `<i class="fa-solid fa-floppy-disk text-slate-950"></i> Save Platform Policy`;
        }
      }
    }

    async function openMfaSetupModal(scope = 'admin') {
      activeMfaScope = scope === 'user' ? 'user' : 'admin';
      const modal = document.getElementById('adminMfaSetupModal');
      const token = getAuthToken();
      if (!token || !modal) return;

      document.getElementById('mfaSetupStep1').classList.remove('hidden');
      document.getElementById('mfaSetupStep3').classList.add('hidden');
      document.getElementById('mfaSetupAlert').classList.add('hidden');
      const codeInput = document.getElementById('mfaVerifyInput');
      if (codeInput) codeInput.value = '';

      const qrContainer = document.getElementById('mfaQrCodeContainer');
      const secretDisplay = document.getElementById('mfaSecretDisplay');
      if (qrContainer) qrContainer.innerHTML = '<div class="py-12 text-slate-500 text-xs flex items-center justify-center"><i class="fa-solid fa-spinner fa-spin mr-2"></i> Generating TOTP Secret...</div>';

      modal.classList.remove('hidden');

      try {
        const res = await fetch(`${getMfaApiPrefix(activeMfaScope)}/setup`, {
          method: 'POST',
          headers: { 'Authorization': `Bearer ${token}` }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Failed to initiate MFA setup"));

        currentMfaSetupSecret = data.secret;
        currentMfaRecoveryCodes = data.recovery_codes || [];
        if (secretDisplay) secretDisplay.textContent = data.secret;

        const totpUri = data.otpauth_uri || data.totp_uri;

        if (qrContainer) {
          qrContainer.innerHTML = '';
          const QRClass = (typeof QRCode !== 'undefined') ? QRCode : ((typeof window !== 'undefined' && window.QRCode) ? window.QRCode : null);
          if (QRClass) {
            new QRClass(qrContainer, {
              text: totpUri,
              width: 170,
              height: 170,
              colorDark: "#020617",
              colorLight: "#ffffff",
              correctLevel: (QRClass.CorrectLevel && QRClass.CorrectLevel.M) !== undefined ? QRClass.CorrectLevel.M : 0
            });
          } else {
            // Graceful fallback to dynamic QR code image or manual entry instructions
            const qrImg = document.createElement('img');
            qrImg.src = `https://api.qrserver.com/v1/create-qr-code/?size=170x170&data=${encodeURIComponent(totpUri)}`;
            qrImg.alt = "MFA TOTP Authenticator QR Code";
            qrImg.className = "w-[170px] h-[170px] mx-auto rounded shadow-sm";
            qrImg.onerror = () => {
              qrContainer.innerHTML = `
                <div class="py-6 px-4 text-center text-slate-400 text-xs">
                  <i class="fa-solid fa-key text-amber-400 text-base mb-2 block"></i>
                  <span>QR code generator offline. Please enter the secret key manually below into your Authenticator app.</span>
                </div>
              `;
            };
            qrContainer.appendChild(qrImg);
          }
        }
        setTimeout(() => {
          if (codeInput) codeInput.focus();
        }, 200);
      } catch (err) {
        if (qrContainer) {
          qrContainer.innerHTML = `<div class="p-4 text-xs text-rose-400 text-center"><i class="fa-solid fa-circle-exclamation mr-1"></i> ${escapeHtml(err.message || "Failed to load MFA setup")}</div>`;
        }
      }
    }

    async function openAdminMfaSetupModal() {
      return openMfaSetupModal('admin');
    }

    function closeAdminMfaSetupModal() {
      const modal = document.getElementById('adminMfaSetupModal');
      if (modal) modal.classList.add('hidden');
      currentMfaSetupSecret = null;
      currentMfaRecoveryCodes = [];
    }

    function copyMfaSecret() {
      if (!currentMfaSetupSecret) return;
      navigator.clipboard.writeText(currentMfaSetupSecret).then(() => {
        showToast("Secret key copied to clipboard!", "info");
      });
    }

    async function submitAdminMfaEnable(event) {
      if (event) event.preventDefault();
      const codeInput = document.getElementById('mfaVerifyInput');
      const alertBox = document.getElementById('mfaSetupAlert');
      const btn = document.getElementById('mfaVerifySubmitBtn');
      const token = getAuthToken();
      const code = (codeInput?.value || '').trim();

      if (!code || code.length !== 6) {
        if (alertBox) {
          alertBox.textContent = "Please enter the dynamic 6-digit code shown in your authenticator app.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Activating...`;
      }
      if (alertBox) alertBox.classList.add('hidden');

      try {
        const payload = {
          secret: currentMfaSetupSecret,
          code: code
        };
        if (currentMfaRecoveryCodes && currentMfaRecoveryCodes.length > 0) {
          payload.recovery_codes = currentMfaRecoveryCodes;
        }

        const res = await fetch(`${getMfaApiPrefix(activeMfaScope)}/enable`, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Verification failed. Invalid code."));

        activeRecoveryCodesList = data.recovery_codes || currentMfaRecoveryCodes || [];
        renderRecoveryCodesGrid('mfaSetupRecoveryGrid', activeRecoveryCodesList);

        // Switch to Step 3 (Backup Codes)
        document.getElementById('mfaSetupStep1').classList.add('hidden');
        document.getElementById('mfaSetupStep3').classList.remove('hidden');

        if (currentUser) {
          currentUser.mfa_enabled = true;
          localStorage.setItem(AUTH_USER_KEY, JSON.stringify(currentUser));
        }
        showToast("Two-Factor Authentication successfully activated!", "success");
        loadUserMfa();
        if (currentUser && currentUser.role === 'admin') {
          loadAdminMfa();
        }
      } catch (err) {
        if (alertBox) {
          alertBox.textContent = err.message || "Failed to activate 2FA.";
          alertBox.classList.remove('hidden');
        }
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = `<i class="fa-solid fa-shield-check text-white"></i> <span>Verify &amp; Activate 2FA</span>`;
        }
      }
    }

    function renderRecoveryCodesGrid(elementId, codes) {
      const container = document.getElementById(elementId);
      if (!container) return;
      container.innerHTML = '';
      (codes || []).forEach(code => {
        const div = document.createElement('div');
        div.className = "px-3 py-2 bg-surface-900 border border-slate-700/80 rounded-lg text-center font-mono text-xs font-bold text-amber-300 tracking-wider select-all shadow-inner";
        div.textContent = code;
        container.appendChild(div);
      });
    }

    function copyRecoveryCodes(codes) {
      const list = codes || activeRecoveryCodesList;
      if (!list || list.length === 0) return;
      const text = `SHIELDCI EMERGENCY RECOVERY CODES\nAccount: ${currentUser ? currentUser.email : 'Admin'}\nDate: ${new Date().toISOString()}\n\nEach code can be used once to unlock your account if you lose your authenticator:\n` + list.join('\n');
      navigator.clipboard.writeText(text).then(() => {
        showToast("Emergency recovery codes copied to clipboard!", "success");
      });
    }

    function downloadRecoveryCodes(codes) {
      const list = codes || activeRecoveryCodesList;
      if (!list || list.length === 0) return;
      const text = `SHIELDCI EMERGENCY RECOVERY CODES\nAccount: ${currentUser ? currentUser.email : 'Admin'}\nDate: ${new Date().toISOString()}\n\nEach single-use recovery code can be used to unlock your account if your device is unavailable:\n\n` + list.map((c, i) => `${i + 1}. ${c}`).join('\n') + `\n\nStore this backup file in a secure password manager or offline vault!`;
      const blob = new Blob([text], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `shieldci-recovery-codes-${(currentUser?.email || 'admin').split('@')[0]}.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast("Recovery codes saved to download file!", "success");
    }

    function openMfaDisableModal(scope = 'admin') {
      activeMfaScope = scope === 'user' ? 'user' : 'admin';
      const modal = document.getElementById('adminMfaDisableModal');
      const alertBox = document.getElementById('adminMfaDisableAlert');
      const pwInput = document.getElementById('adminMfaDisablePassword');
      const warnText = document.getElementById('mfaDisableWarningText');
      const pwLabel = document.getElementById('mfaDisablePasswordLabel');
      if (warnText) {
        warnText.innerHTML = activeMfaScope === 'admin'
          ? '<i class="fa-solid fa-triangle-exclamation mr-1.5 text-amber-400"></i> Disabling two-factor authentication significantly reduces administrator account security. You will only need your password to access governance controls.'
          : '<i class="fa-solid fa-triangle-exclamation mr-1.5 text-amber-400"></i> Disabling two-factor authentication reduces your account security. You will only need your password to sign in.';
      }
      if (pwLabel) {
        pwLabel.textContent = activeMfaScope === 'admin' ? 'Current Administrator Password' : 'Current Account Password';
      }
      if (alertBox) alertBox.classList.add('hidden');
      if (pwInput) pwInput.value = '';
      if (modal) modal.classList.remove('hidden');
    }

    function openAdminDisableMfaModal() {
      openMfaDisableModal('admin');
    }

    function closeAdminDisableMfaModal() {
      const modal = document.getElementById('adminMfaDisableModal');
      if (modal) modal.classList.add('hidden');
    }

    async function confirmDisableAdminMfa(event) {
      if (event) event.preventDefault();
      const pwInput = document.getElementById('adminMfaDisablePassword');
      const alertBox = document.getElementById('adminMfaDisableAlert');
      const btn = document.getElementById('adminMfaDisableBtn');
      const token = getAuthToken();
      const password = (pwInput?.value || '').trim();

      if (!password) {
        if (alertBox) {
          alertBox.textContent = "Please enter your current password to confirm.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Deactivating...`;
      }
      if (alertBox) alertBox.classList.add('hidden');

      try {
        const res = await fetch(`${getMfaApiPrefix(activeMfaScope)}/disable`, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ password })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Failed to disable MFA. Please verify password."));

        if (currentUser) {
          currentUser.mfa_enabled = false;
          localStorage.setItem(AUTH_USER_KEY, JSON.stringify(currentUser));
        }
        closeAdminDisableMfaModal();
        showToast("Two-Factor Authentication disabled.", "info");
        loadUserMfa();
        if (currentUser && currentUser.role === 'admin') {
          loadAdminMfa();
        }
      } catch (err) {
        if (alertBox) {
          alertBox.textContent = err.message;
          alertBox.classList.remove('hidden');
        }
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = `<i class="fa-solid fa-power-off"></i> Disable 2FA`;
        }
      }
    }

    function openRecoveryCodesModal(scope = 'admin') {
      activeMfaScope = scope === 'user' ? 'user' : 'admin';
      const modal = document.getElementById('adminRecoveryCodesModal');
      document.getElementById('adminRecoveryCodesSection')?.classList.add('hidden');
      if (!modal) return;
      modal.classList.remove('hidden');
    }

    function openAdminRecoveryCodesModal() {
      openRecoveryCodesModal('admin');
    }

    function closeAdminRecoveryCodesModal() {
      const modal = document.getElementById('adminRecoveryCodesModal');
      if (modal) modal.classList.add('hidden');
    }

    async function regenerateAdminRecoveryCodes() {
      if (!confirm("Regenerating recovery codes will invalidate all existing recovery codes. Proceed?")) {
        return;
      }
      const token = getAuthToken();
      const btn = document.getElementById('regenerateCodesBtn');
      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Generating...`;
      }

      try {
        const res = await fetch(`${getMfaApiPrefix(activeMfaScope)}/regenerate-recovery-codes`, {
          method: 'POST',
          headers: { 'Authorization': `Bearer ${token}` }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Failed to regenerate recovery codes"));

        activeRecoveryCodesList = data.recovery_codes || [];
        renderRecoveryCodesGrid('adminRecoveryCodesGrid', activeRecoveryCodesList);
        document.getElementById('adminRecoveryCodesSection')?.classList.remove('hidden');
        showToast("New recovery codes generated! Please store them securely.", "success");
        loadUserMfa();
        if (currentUser && currentUser.role === 'admin') {
          loadAdminMfa();
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = `<i class="fa-solid fa-arrows-rotate"></i> <span>Regenerate New Codes</span>`;
        }
      }
    }

    // ==========================================
    // Self-Service Account Deletion
    // ==========================================
    function openDeleteAccountModal() {
      if (!currentUser) {
        showToast("Please sign in to manage your account.", "warning");
        openAuthModal('login');
        return;
      }
      const modal = document.getElementById('deleteAccountModal');
      const alertBox = document.getElementById('deleteAccountAlert');
      const emailSpan = document.getElementById('deleteAccountEmailTarget');
      const confirmInput = document.getElementById('deleteAccountConfirmInput');
      const pwInput = document.getElementById('deleteAccountPassword');
      const mfaWrapper = document.getElementById('deleteAccountMfaWrapper');
      const mfaInput = document.getElementById('deleteAccountMfaCode');

      if (alertBox) alertBox.classList.add('hidden');
      if (emailSpan) emailSpan.textContent = currentUser.email || '';
      if (confirmInput) confirmInput.value = '';
      if (pwInput) pwInput.value = '';
      if (mfaInput) {
        mfaInput.value = '';
        mfaInput.required = Boolean(currentUser.mfa_enabled);
      }
      if (mfaWrapper) {
        if (currentUser.mfa_enabled) {
          mfaWrapper.classList.remove('hidden');
        } else {
          mfaWrapper.classList.add('hidden');
        }
      }
      if (modal) modal.classList.remove('hidden');
    }

    function closeDeleteAccountModal() {
      const modal = document.getElementById('deleteAccountModal');
      if (modal) modal.classList.add('hidden');
    }

    async function submitDeleteAccount(event) {
      if (event && event.preventDefault) event.preventDefault();
      const confirmInput = document.getElementById('deleteAccountConfirmInput');
      const pwInput = document.getElementById('deleteAccountPassword');
      const mfaInput = document.getElementById('deleteAccountMfaCode');
      const alertBox = document.getElementById('deleteAccountAlert');
      const btn = document.getElementById('deleteAccountSubmitBtn');
      const token = getAuthToken();

      const showErr = (msg) => {
        if (alertBox) {
          alertBox.textContent = msg;
          alertBox.classList.remove('hidden');
        } else {
          showToast(msg, "error");
        }
      };

      const phrase = (confirmInput?.value || '').trim().toUpperCase();
      const password = pwInput?.value || '';
      const mfaCode = (mfaInput?.value || '').trim() || null;

      if (phrase !== 'DELETE') {
        showErr("Please type DELETE in the confirmation box to proceed.");
        return;
      }
      if (!password) {
        showErr("Please enter your current password to confirm account deletion.");
        return;
      }
      if (currentUser?.mfa_enabled && !mfaCode) {
        showErr("Please enter your 2FA authenticator or recovery code.");
        return;
      }

      const origHtml = btn ? btn.innerHTML : '';
      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Deleting...`;
      }
      if (alertBox) alertBox.classList.add('hidden');

      try {
        const res = await fetch('/api/auth/account', {
          method: 'DELETE',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ password, mfa_code: mfaCode })
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(formatApiError(data, "Unable to delete account."));
        }

        closeDeleteAccountModal();
        currentScanData = null;
        document.getElementById('resultsSection')?.classList.add('hidden');
        clearAuthState();
        showToast(data.message || "Your account has been permanently deleted.", "info");
      } catch (err) {
        showErr(err.message || "Account deletion failed.");
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = origHtml;
        }
      }
    }

    // ==========================================
    // User Scan Inspection Modal
    // ==========================================
    async function openUserScansModal(userId, userEmail, userName, scanCount) {
      const modal = document.getElementById('adminUserScansModal');
      const titleEmail = document.getElementById('userScansModalEmail');
      const titleName = document.getElementById('userScansModalName');
      const countBadge = document.getElementById('userScansModalCount');
      const tbody = document.getElementById('userScansModalTableBody');
      const token = getAuthToken();
      if (!modal || !token) return;

      activeInspectedUserId = userId;
      if (titleEmail) titleEmail.textContent = userEmail;
      if (titleName) titleName.textContent = userName || 'Anonymous User';
      if (countBadge) countBadge.textContent = `${scanCount || 0} Total Scans`;

      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="6" class="px-5 py-12 text-center text-slate-500"><i class="fa-solid fa-spinner fa-spin mr-2"></i> Querying scan activity log for ${escapeHtml(userEmail)}...</td></tr>`;
      }
      modal.classList.remove('hidden');

      try {
        const res = await fetch(`/api/admin/users/${userId}/scans`, {
          headers: { 'Authorization': `Bearer ${token}` }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Failed to fetch user scan activity"));

        const scans = data.scans || [];
        if (countBadge) countBadge.textContent = `${scans.length} Scans Run`;

        if (scans.length === 0) {
          tbody.innerHTML = `
            <tr>
              <td colspan="6" class="px-5 py-12 text-center text-slate-500">
                <i class="fa-solid fa-folder-open text-2xl mb-2 text-slate-600 block"></i>
                <span>No scans recorded for this user yet.</span>
              </td>
            </tr>
          `;
          return;
        }

        tbody.innerHTML = '';
        scans.forEach(s => {
          const tr = document.createElement('tr');
          tr.className = "hover:bg-surface-850/50 transition-colors";

          let gradeColor = 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
          if (s.risk_grade === 'B') gradeColor = 'text-sky-400 bg-sky-500/10 border-sky-500/30';
          else if (s.risk_grade === 'C') gradeColor = 'text-amber-400 bg-amber-500/10 border-amber-500/30';
          else if (s.risk_grade === 'D') gradeColor = 'text-orange-400 bg-orange-500/10 border-orange-500/30';
          else if (s.risk_grade === 'F') gradeColor = 'text-rose-400 bg-rose-500/10 border-rose-500/30';

          const dateStr = s.timestamp ? new Date(s.timestamp).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'N/A';
          const domainLabel = s.target_type === 'website' ? '🌐 Web & API' : (s.target_type === 'database' ? '🗄️ Database' : '💻 Code & CI/CD');

          tr.innerHTML = `
            <td class="px-5 py-3.5">
              <div class="font-mono font-bold text-white text-xs truncate max-w-[220px]" title="${escapeHtml(s.repo_name || s.target_path)}">${escapeHtml(s.repo_name || s.target_path || 'Unnamed Scan')}</div>
              <div class="text-[10px] text-slate-500 font-mono truncate max-w-[220px]">${escapeHtml(s.scan_id)}</div>
            </td>
            <td class="px-5 py-3.5 text-xs">
              <span class="px-2 py-0.5 rounded text-[10px] font-mono bg-surface-900 border border-slate-700/60 text-slate-300">${domainLabel}</span>
            </td>
            <td class="px-5 py-3.5 text-xs text-slate-400 font-mono">
              ${escapeHtml(dateStr)}
            </td>
            <td class="px-5 py-3.5">
              <span class="px-2.5 py-1 rounded-full text-[10px] font-bold font-mono border ${gradeColor} inline-flex items-center gap-1.5">
                <span>Grade ${escapeHtml(s.risk_grade || 'N/A')}</span>
                <span class="text-slate-400 text-[10px]">(${escapeHtml(s.pipeline_exposure_score || 0)}/100)</span>
              </span>
            </td>
            <td class="px-5 py-3.5 text-xs">
              <div class="flex items-center gap-2">
                <span class="font-bold text-white">${escapeHtml(s.total_findings || 0)} findings</span>
                <span class="text-[10px] text-rose-400 font-semibold font-mono">${escapeHtml(s.critical_count || 0)} crit</span>
                <span class="text-[10px] text-amber-400 font-semibold font-mono">${escapeHtml(s.high_count || 0)} high</span>
              </div>
            </td>
            <td class="px-5 py-3.5 text-right space-x-2">
              <button data-sc-fn="goHref" data-sc-a0="/api/scans/${escapeHtml(s.scan_id)}/export?format=pdf" class="px-2 py-1 bg-rose-600/20 hover:bg-rose-600/40 text-rose-300 rounded text-xs font-semibold transition" title="Export PDF Audit Report">
                <i class="fa-solid fa-file-pdf"></i>
              </button>
              <button data-sc-fn="viewScanFromModal" data-sc-a0="${escapeHtml(s.scan_id)}" class="px-2.5 py-1 rounded-lg text-xs font-semibold bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 border border-indigo-500/30 transition inline-flex items-center gap-1 cursor-pointer" title="Inspect report in auditor">
                <i class="fa-solid fa-eye text-[10px]"></i> <span>View</span>
              </button>
            </td>
          `;
          tbody.appendChild(tr);
        });

      } catch (err) {
        if (tbody) {
          tbody.innerHTML = `<tr><td colspan="6" class="px-5 py-8 text-center text-rose-400"><i class="fa-solid fa-circle-exclamation mr-2"></i> ${escapeHtml(err.message)}</td></tr>`;
        }
      }
    }

    function closeUserScansModal() {
      const modal = document.getElementById('adminUserScansModal');
      if (modal) modal.classList.add('hidden');
      activeInspectedUserId = null;
    }

    function viewScanFromModal(scanId) {
      closeUserScansModal();
      loadAndDisplayScan(scanId);
    }

    async function promptResetUserMfa(userId, userEmail) {
      if (!confirm(`Are you sure you want to reset Multi-Factor Authentication for:\n${userEmail}?\n\nThis will immediately revoke their TOTP authenticator secret and all emergency recovery codes. The user will be required to re-enroll next time.`)) {
        return;
      }
      const token = getAuthToken();
      if (!token) return;

      try {
        const res = await fetch(`/api/admin/users/${userId}/reset-mfa`, {
          method: 'POST',
          headers: { 'Authorization': `Bearer ${token}` }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Failed to reset user MFA"));
        showToast(`MFA has been successfully revoked for ${userEmail}.`, "success");
        loadAdminUsers();
        loadAdminMfa();
      } catch (err) {
        showToast(err.message, "error");
      }
    }

    // ==========================================
    // Login 2FA Challenge Modal Controller
    // ==========================================
    function openMfaChallengeModal(mfaToken, roleContext, onSuccess) {
      mfaChallengeToken = mfaToken;
      mfaChallengeCallback = onSuccess;
      isRecoveryCodeMode = false;

      const modal = document.getElementById('mfaChallengeModal');
      const input = document.getElementById('mfaChallengeCodeInput');
      const alertBox = document.getElementById('mfaChallengeAlert');
      const title = document.getElementById('mfaChallengeTitle');
      const desc = document.getElementById('mfaChallengeDesc');
      const toggleBtn = document.getElementById('mfaChallengeToggleBtn');

      if (alertBox) alertBox.classList.add('hidden');
      if (title) title.textContent = "Two-Factor Verification Required";
      if (desc) desc.textContent = "Enter the dynamic 6-digit verification code from your authenticator app.";
      if (toggleBtn) toggleBtn.innerHTML = `<i class="fa-solid fa-key mr-1"></i> Lost device? Use emergency recovery code`;
      if (input) {
        input.value = '';
        input.placeholder = "000000";
        input.maxLength = 6;
        setTimeout(() => input.focus(), 150);
      }
      if (modal) modal.classList.remove('hidden');
    }

    function toggleMfaChallengeMode() {
      isRecoveryCodeMode = !isRecoveryCodeMode;
      const input = document.getElementById('mfaChallengeCodeInput');
      const desc = document.getElementById('mfaChallengeDesc');
      const toggleBtn = document.getElementById('mfaChallengeToggleBtn');
      const alertBox = document.getElementById('mfaChallengeAlert');
      if (alertBox) alertBox.classList.add('hidden');

      if (isRecoveryCodeMode) {
        if (desc) desc.textContent = "Enter one of your 8-character emergency single-use recovery codes.";
        if (toggleBtn) toggleBtn.innerHTML = `<i class="fa-solid fa-mobile-screen-button mr-1"></i> Switch back to 6-digit Authenticator code`;
        if (input) {
          input.placeholder = "A1B2C3D4";
          input.maxLength = 8;
          input.value = '';
          input.focus();
        }
      } else {
        if (desc) desc.textContent = "Enter the dynamic 6-digit verification code from your authenticator app.";
        if (toggleBtn) toggleBtn.innerHTML = `<i class="fa-solid fa-key mr-1"></i> Lost device? Use emergency recovery code`;
        if (input) {
          input.placeholder = "000000";
          input.maxLength = 6;
          input.value = '';
          input.focus();
        }
      }
    }

    function closeMfaChallengeModal() {
      const modal = document.getElementById('mfaChallengeModal');
      if (modal) modal.classList.add('hidden');
      mfaChallengeToken = null;
      mfaChallengeCallback = null;
    }

    async function submitMfaChallenge(event) {
      if (event) event.preventDefault();
      const input = document.getElementById('mfaChallengeCodeInput');
      const alertBox = document.getElementById('mfaChallengeAlert');
      const btn = document.getElementById('mfaChallengeSubmitBtn');
      const code = (input?.value || '').trim();

      if (!code) {
        if (alertBox) {
          alertBox.textContent = isRecoveryCodeMode ? "Please enter an 8-character recovery code." : "Please enter your 6-digit authenticator code.";
          alertBox.classList.remove('hidden');
        }
        return;
      }

      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1"></i> Verifying...`;
      }
      if (alertBox) alertBox.classList.add('hidden');

      try {
        const res = await fetch('/api/auth/mfa/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mfa_token: mfaChallengeToken,
            code: code
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(formatApiError(data, "Verification failed. Invalid code or token expired."));

        const callback = mfaChallengeCallback;
        closeMfaChallengeModal();

        if (callback) {
          callback(data);
        } else {
          setAuthState(data.access_token, data.user);
          showToast(`Welcome back, ${data.user.full_name || data.user.email}!`, "success");
        }
      } catch (err) {
        if (alertBox) {
          alertBox.textContent = err.message;
          alertBox.classList.remove('hidden');
        }
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = `<i class="fa-solid fa-shield-check"></i> Verify &amp; Sign In`;
        }
      }
    }

    // Initialize defaults on load
    window.addEventListener('DOMContentLoaded', () => {
      initThemeState();
      initShowcaseState();
      initAuth();
      handleVerifyEmailLinkOnLoad();
      fetchQuota();
      fetchOverviewStats();
      renderPresets('repository');

      const hash = (window.location.hash || '').toLowerCase();
      if (hash === '#workspace' || hash === '#user' || hash === '#domain1') {
        switchNavTab('user');
        switchUserSubTab('domain1');
        executeScan('repository');
      } else if (hash === '#domain2' || hash === '#web') {
        switchNavTab('user');
        switchUserSubTab('domain2');
        executeScan('website');
      } else if (hash === '#domain3' || hash === '#db') {
        switchNavTab('user');
        switchUserSubTab('domain3');
        executeScan('database');
      } else if (hash === '#admin') {
        switchNavTab('admin');
      } else {
        switchNavTab('home');
      }
    });

// ==============================================================
// STRICT CSP EVENT DELEGATION RUNTIME (Zero unsafe-inline / eval)
// ==============================================================
const SC_HANDLERS = {
  h_1: function(event) { switchNavTab('home') },
  h_2: function(event) { switchNavTab('docs') },
  h_3: function(event) { switchNavTab('admin') },
  h_4: function(event) { refreshDatabaseState(true) },
  h_5: function(event) { openShowcaseTourModal() },
  h_6: function(event) { cycleQuickTheme() },
  h_7: function(event) { openAuthModal('login') },
  h_8: function(event) { openAuthModal('signup') },
  h_9: function(event) { openUserPasswordModal() },
  h_10: function(event) { handleLogout() },
  h_11: function(event) { document.getElementById('toxicCorrelationSection').scrollIntoView({behavior:'smooth'}) },
  h_12: function(event) { switchNavTab('user') },
  h_13: function(event) { document.getElementById('heroCockpitSection').scrollIntoView({behavior:'smooth'}) },
  h_14: function(event) { simulateHomeAutoPatch() },
  h_15: function(event) { switchCliTab('terminal') },
  h_16: function(event) { switchCliTab('github') },
  h_17: function(event) { switchCliTab('gitlab') },
  h_18: function(event) { copyCliSnippet() },
  h_19: function(event) { toggleFaq(1) },
  h_20: function(event) { toggleFaq(2) },
  h_21: function(event) { toggleFaq(3) },
  h_22: function(event) { toggleFaq(4) },
  h_23: function(event) { toggleFaq(5) },
  h_24: function(event) { switchNavTab('domain1') },
  h_25: function(event) { switchNavTab('domain2') },
  h_26: function(event) { switchNavTab('domain3') },
  h_27: function(event) { switchNavTab('portal') },
  h_28: function(event) { toggleShowcaseView() },
  h_29: function(event) { switchShowcaseTab('all') },
  h_30: function(event) { switchShowcaseTab('domain1') },
  h_31: function(event) { switchShowcaseTab('domain2') },
  h_32: function(event) { switchShowcaseTab('domain3') },
  h_33: function(event) { switchShowcaseTab('remediation') },
  h_34: function(event) { launchVectorPreset('domain1') },
  h_35: function(event) { launchVectorPreset('domain2') },
  h_36: function(event) { launchVectorPreset('domain3') },
  h_37: function(event) { switchUserSubTab('domain1') },
  h_38: function(event) { switchUserSubTab('domain2') },
  h_39: function(event) { switchUserSubTab('domain3') },
  h_40: function(event) { switchUserSubTab('portal') },
  h_41: function(event) { setRepoSubmode('git') },
  h_42: function(event) { setRepoSubmode('upload') },
  h_43: function(event) { handleDragOver(event) },
  h_44: function(event) { handleDragLeave(event) },
  h_45: function(event) { handleFileDrop(event) },
  h_46: function(event) { document.getElementById('fileInput').click() },
  h_47: function(event) { handleFileSelect(event) },
  h_48: function(event) { applyPreset('repo-github') },
  h_49: function(event) { document.getElementById('pesThresholdVal').innerText = this.value },
  h_50: function(event) { executeDomainScan('repository') },
  h_51: function(event) { applyPreset('web-example') },
  h_52: function(event) { applyPreset('web-httpbin') },
  h_53: function(event) { executeDomainScan('website') },
  h_54: function(event) { applyPreset('db-redis') },
  h_55: function(event) { applyPreset('db-postgres') },
  h_56: function(event) { applyPreset('db-elastic') },
  h_57: function(event) { executeDomainScan('database') },
  h_58: function(event) { switchUserAuthMode('login') },
  h_59: function(event) { switchUserAuthMode('signup') },
  h_60: function(event) { handleUserLoginSubmit(event) },
  h_61: function(event) { openForgotPasswordFlow('user', document.getElementById('userLoginEmail')?.value) },
  h_62: function(event) { handleUserSignupSubmit(event) },
  h_63: function(event) { handleUserPortalPasswordSubmit(event) },
  h_64: function(event) { togglePasswordVisibility('userPortalCurrentPw', 'eyeIconUserPortalCurrent') },
  h_65: function(event) { togglePasswordVisibility('userPortalNewPw', 'eyeIconUserPortalNew') },
  h_66: function(event) { togglePasswordVisibility('userPortalConfirmPw', 'eyeIconUserPortalConfirm') },
  h_67: function(event) { setUserTargetType('repository') },
  h_68: function(event) { setUserTargetType('website') },
  h_69: function(event) { setUserTargetType('database') },
  h_70: function(event) { executeUserScan() },
  h_71: function(event) { exportUserScan('pdf') },
  h_72: function(event) { exportUserScan('sarif') },
  h_73: function(event) { exportUserScan('json') },
  h_74: function(event) { exportUserScan('csv') },
  h_75: function(event) { toggleDropdown('exportMenu') },
  h_76: function(event) { exportCurrentScan('pdf') },
  h_77: function(event) { exportCurrentScan('sarif') },
  h_78: function(event) { exportCurrentScan('json') },
  h_79: function(event) { exportCurrentScan('csv') },
  h_80: function(event) { downloadCurrentPatch() },
  h_81: function(event) { createScheduleFromCurrent() },
  h_82: function(event) { executeScan() },
  h_83: function(event) { toggleAttackSimulation() },
  h_84: function(event) { prevSimulationStep() },
  h_85: function(event) { nextSimulationStep() },
  h_86: function(event) { resetAttackSimulation() },
  h_87: function(event) { jumpToSimulationStep(1) },
  h_88: function(event) { jumpToSimulationStep(2) },
  h_89: function(event) { jumpToSimulationStep(3) },
  h_90: function(event) { jumpToSimulationStep(4) },
  h_91: function(event) { jumpToSimulationStep(5) },
  h_92: function(event) { openCopilotDrawer('Explain the active simulation step') },
  h_93: function(event) { document.getElementById('nodeInspectorPanel').classList.add('hidden') },
  h_94: function(event) { openAIFixFromInspector() },
  h_95: function(event) { openPatchModal() },
  h_96: function(event) { switchResultTab('findings') },
  h_97: function(event) { switchResultTab('sbom') },
  h_98: function(event) { filterFindings() },
  h_99: function(event) { filterFindings() },
  h_100: function(event) { openBatchFixModal() },
  h_101: function(event) { switchAdminInlineMode('login') },
  h_102: function(event) { switchAdminInlineMode('signup') },
  h_103: function(event) { handleAdminInlineLogin(event) },
  h_104: function(event) { openForgotPasswordFlow('admin', document.getElementById('adminInlineEmail')?.value) },
  h_105: function(event) { toggleAuthPassword('adminInlinePassword', 'adminInlineEye') },
  h_106: function(event) { handleAdminInlineSignup(event) },
  h_107: function(event) { toggleAuthPassword('adminInlineSignupPassword', 'adminInlineSignupEye') },
  h_108: function(event) { openAdminLoginModal() },
  h_109: function(event) { loadAdminUsers(true) },
  h_110: function(event) { openAdminCreateModal() },
  h_111: function(event) { switchAdminSubTab('overview') },
  h_112: function(event) { switchAdminSubTab('users') },
  h_113: function(event) { switchAdminSubTab('schedules') },
  h_114: function(event) { switchAdminSubTab('history') },
  h_115: function(event) { switchAdminSubTab('settings') },
  h_116: function(event) { switchAdminSubTab('mfa') },
  h_117: function(event) { filterAdminUsersTable() },
  h_118: function(event) { createNewSchedule() },
  h_119: function(event) { loadSchedules() },
  h_120: function(event) { loadScanHistory() },
  h_121: function(event) { loadScanHistory() },
  h_122: function(event) { confirmResetSettings() },
  h_123: function(event) { saveSettings() },
  h_124: function(event) { switchSettingsSubTab('gates') },
  h_125: function(event) { switchSettingsSubTab('scanner') },
  h_126: function(event) { switchSettingsSubTab('scoring') },
  h_127: function(event) { switchSettingsSubTab('alerts') },
  h_128: function(event) { switchSettingsSubTab('appearance') },
  h_129: function(event) { switchSettingsSubTab('account') },
  h_130: function(event) { syncPesInput(this.value) },
  h_131: function(event) { syncPesSlider(this.value) },
  h_132: function(event) { syncEntropySlider(this.value) },
  h_133: function(event) { sendTestWebhook() },
  h_134: function(event) { updateProfileSettings() },
  h_135: function(event) { toggleSettingsPassword('settingsCurrentPassword', 'eyeIconCurrentPw') },
  h_136: function(event) { toggleSettingsPassword('settingsNewPassword', 'eyeIconNewPw') },
  h_137: function(event) { changePasswordSettings(event) },
  h_138: function(event) { copyApiToken() },
  h_139: function(event) { setEnterpriseDefaultTheme() },
  h_140: function(event) { toggleAmbientGlow(this.checked) },
  h_141: function(event) { toggleHighContrast(this.checked) },
  h_142: function(event) { loadAdminMfa() },
  h_143: function(event) { saveAdminMfaPolicy() },
  h_144: function(event) {
    switchNavTab('domain1');
    setRepoSubmode('git');
    const urlEl = document.getElementById('gitRepoUrl');
    if (urlEl) urlEl.value = './sample_vulnerable_repo';
    const branchEl = document.getElementById('gitBranch');
    if (branchEl) branchEl.value = '';
    executeDomainScan('repository');
  },
  h_145: function(event) {
    switchNavTab('domain2');
    const webEl = document.getElementById('webTargetUrl');
    if (webEl) webEl.value = 'https://example.com';
    executeDomainScan('website');
  },
  h_146: function(event) { closeAuthModal() },
  h_147: function(event) { switchAuthTab('login') },
  h_148: function(event) { switchAuthTab('admin') },
  h_149: function(event) { switchAuthTab('signup') },
  h_150: function(event) { handleLoginSubmit(event) },
  h_151: function(event) { openForgotPasswordFlow(currentAuthTabMode === 'admin' ? 'admin' : 'user', document.getElementById('loginEmail')?.value) },
  h_152: function(event) { toggleAuthPassword('loginPassword', 'loginEyeIcon') },
  h_153: function(event) { switchAuthTab('admin_signup') },
  h_154: function(event) { handleSignupSubmit(event) },
  h_155: function(event) { handleSignupRoleChange() },
  h_156: function(event) { toggleAuthPassword('signupPassword', 'signupEyeIcon') },
  h_157: function(event) { toggleForgotRole() },
  h_158: function(event) { handleForgotPasswordRequest(event) },
  h_159: function(event) { cancelForgotPasswordFlow() },
  h_160: function(event) { handleForgotPasswordConfirm(event) },
  h_161: function(event) { autoFillForgotCode() },
  h_162: function(event) { toggleAuthPassword('forgotNewPassword', 'forgotNewEye') },
  h_163: function(event) { toggleAuthPassword('forgotConfirmPassword', 'forgotConfirmEye') },
  h_164: function(event) { backToForgotStep1() },
  h_165: function(event) { closePatchModal() },
  h_166: function(event) { copyModalPatch() },
  h_167: function(event) { closeAIFixModal() },
  h_168: function(event) { copyAIFixPatch() },
  h_169: function(event) { submitAIFixGitHubPR(event) },
  h_170: function(event) { closeBatchFixModal() },
  h_171: function(event) { submitBatchAIFixGitHubPR(event) },
  h_172: function(event) { toggleCopilotDrawer() },
  h_173: function(event) { sendCopilotPreset('What is our blast radius?') },
  h_174: function(event) { sendCopilotPreset('Explain toxic combination #1') },
  h_175: function(event) { sendCopilotPreset('How do I fix top finding?') },
  h_176: function(event) { handleCopilotSubmit(event) },
  h_177: function(event) { closeAdminCreateModal() },
  h_178: function(event) { handleAdminCreateUser(event) },
  h_179: function(event) { closeRoleDelegationModal() },
  h_180: function(event) { handleRoleDelegationSubmit(event) },
  h_181: function(event) { onDelegationRoleChange() },
  h_182: function(event) { closeUserPasswordModal() },
  h_183: function(event) { handleUserPasswordChangeSubmit(event) },
  h_184: function(event) { togglePasswordVisibility('userModalCurrentPw', 'eyeIconUserModalCurrent') },
  h_185: function(event) { togglePasswordVisibility('userModalNewPw', 'eyeIconUserModalNew') },
  h_186: function(event) { togglePasswordVisibility('userModalConfirmPw', 'eyeIconUserModalConfirm') },
  h_187: function(event) { closeShowcaseTourModal() },
  h_188: function(event) { prevTourSlide() },
  h_189: function(event) { nextTourSlide() },
  h_190: function(event) { closeAdminMfaSetupModal() },
  h_191: function(event) { copyMfaSecret() },
  h_192: function(event) { submitAdminMfaEnable(event) },
  h_193: function(event) { copyRecoveryCodes() },
  h_194: function(event) { downloadRecoveryCodes() },
  h_195: function(event) { closeUserScansModal() },
  h_196: function(event) { closeAdminDisableMfaModal() },
  h_197: function(event) { confirmDisableAdminMfa(event) },
  h_198: function(event) { closeAdminRecoveryCodesModal() },
  h_199: function(event) { regenerateAdminRecoveryCodes() },
  h_200: function(event) { submitMfaChallenge(event) },
  h_201: function(event) { toggleMfaChallengeMode() },
  h_202: function(event) { closeMfaChallengeModal() },
  h_203: function(event) { openAdminRecoveryCodesModal() },
  h_204: function(event) { openAdminDisableMfaModal() },
  h_205: function(event) { openAdminMfaSetupModal() },
  h_206: function(event) { resendForgotPasswordCode() },
  h_207: function(event) { openForgotPasswordFromSession() },
  h_208: function(event) { switchNavTab('settings') },
  h_209: function(event) { switchUserSubTab('settings') },
  h_210: function(event) { openDeleteAccountModal() },
  h_211: function(event) { closeDeleteAccountModal() },
  h_212: function(event) { submitDeleteAccount(event) },
  h_213: function(event) { loadUserMfa() },
  h_214: function(event) { openMfaSetupModal('user') },
  h_215: function(event) { openRecoveryCodesModal('user') },
  h_216: function(event) { openMfaDisableModal('user') },
  h_217: function(event) { switchUserSettingsInnerTab('general') },
  h_218: function(event) { switchUserSettingsInnerTab('history') },
  h_219: function(event) { loadUserScanHistory() },
  h_220: function(event) { loadUserScanHistory() },
  h_221: function(event) { handleEmailVerificationSubmit(event) },
  h_222: function(event) { resendVerificationEmail() },
  h_223: function(event) { cancelEmailVerificationFlow() },
  h_224: function(event) { autoFillEmailVerifyCode() }
};

const SC_ACTIONS = {
  openAIFixModal: (id) => openAIFixModal(id),
  copyPatch: (patch) => copyPatch(patch),
  goHref: (url) => { downloadAuthenticatedFile(url, 'shieldci_report.pdf'); },
  loadAndDisplayScan: (id) => loadAndDisplayScan(id),
  deleteScanRecord: (id) => deleteScanRecord(id),
  triggerScheduleNow: (id) => triggerScheduleNow(id),
  deleteScheduleRecord: (id) => deleteScheduleRecord(id),
  inspectGraphNode: (id) => inspectGraphNode(id),
  probeDiscoveredTarget: (target, type) => probeDiscoveredTarget(target, type),
  applyTheme: (id, save) => applyTheme(id, save === 'true'),
  openUserScansModal: (id, email, name, count) => openUserScansModal(id, email, name, Number(count)),
  openRoleDelegationModal: (id, email, role, dom, name) => openRoleDelegationModal(id, email, role, dom, name),
  promptResetUserMfa: (id, email) => promptResetUserMfa(id, email),
  deleteAdminUser: (id, email) => deleteAdminUser(id, email),
  showTourSlide: (idx) => showTourSlide(Number(idx)),
  viewScanFromModal: (id) => viewScanFromModal(id)
};

['click', 'change', 'submit', 'input', 'dragover', 'dragleave', 'drop'].forEach((evType) => {
  document.addEventListener(evType, (e) => {
    const attr = 'data-sc-' + evType;
    const el = e.target && e.target.closest ? e.target.closest('[' + attr + ']') : null;
    if (el) {
      const hid = el.getAttribute(attr);
      const fn = SC_HANDLERS[hid];
      if (fn) {
        const res = fn.call(el, e);
        if (res === false) e.preventDefault();
      }
    }
    if (evType === 'click') {
      const actEl = e.target && e.target.closest ? e.target.closest('[data-sc-fn]') : null;
      if (actEl) {
        const fnName = actEl.getAttribute('data-sc-fn');
        const act = SC_ACTIONS[fnName];
        if (act) {
          const args = [];
          for (let i = 0; i < 6; i++) {
            const val = actEl.getAttribute('data-sc-a' + i);
            if (val === null) break;
            args.push(val);
          }
          act(...args);
        }
      }
    }
  });
});
