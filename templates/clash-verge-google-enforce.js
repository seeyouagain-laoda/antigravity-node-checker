// Clash Verge 全局增强脚本模板：Google / Antigravity / Gemini 强制前置走代理
// 用法：在 Clash Verge「订阅」页点击顶部「全局扩展脚本」粘贴保存，切换任意订阅均自动生效。

function main(config, profileName) {
  var groups = config['proxy-groups'] || [];
  var target = '';
  // 按常见机场主策略组关键字动态匹配，跳过内置策略
  var candidates = ['节点选择', '手动选择', 'Proxy', 'PROXY', '🚀'];
  for (var c = 0; c < candidates.length && !target; c++) {
    for (var i = 0; i < groups.length; i++) {
      var name = groups[i] && groups[i].name ? String(groups[i].name) : '';
      if (name === 'GLOBAL' || name === 'DIRECT' || name === 'REJECT') continue;
      if (name.indexOf(candidates[c]) !== -1) {
        target = name;
        break;
      }
    }
  }
  // 兜底：选第一个非 GLOBAL 的 select 策略组
  if (!target) {
    for (var j = 0; j < groups.length; j++) {
      var g = groups[j];
      if (g && g.type === 'select' && g.name && g.name !== 'GLOBAL') {
        target = g.name;
        break;
      }
    }
  }
  if (!target) return config;

  // 前置置顶规则：避免被底部规则或错误 GEOSITE 分到 DIRECT
  var forcedProxyRules = [
    'DOMAIN-SUFFIX,googleapis.com,' + target,
    'DOMAIN-SUFFIX,google.com,' + target,
    'DOMAIN-SUFFIX,google.com.hk,' + target,
    'DOMAIN-SUFFIX,google.com.tw,' + target,
    'DOMAIN-SUFFIX,google.co.jp,' + target,
    'DOMAIN-SUFFIX,googleusercontent.com,' + target,
    'DOMAIN-SUFFIX,googlevideo.com,' + target,
    'DOMAIN-SUFFIX,gstatic.com,' + target,
    'DOMAIN-SUFFIX,gvt1.com,' + target,
    'DOMAIN-SUFFIX,gvt2.com,' + target,
    'DOMAIN-SUFFIX,ggpht.com,' + target,
    'DOMAIN-SUFFIX,youtube.com,' + target,
    'DOMAIN-SUFFIX,youtu.be,' + target,
    'DOMAIN-SUFFIX,ytimg.com,' + target,
    'DOMAIN-SUFFIX,withgoogle.com,' + target,
    'DOMAIN-SUFFIX,deepmind.com,' + target,
    'DOMAIN-SUFFIX,deepmind.google,' + target,
    'DOMAIN-SUFFIX,antigravity.google,' + target,
    'DOMAIN-SUFFIX,google.dev,' + target,
    'DOMAIN-SUFFIX,ai.google.dev,' + target,
    'DOMAIN-SUFFIX,notebooklm.google,' + target,
    'DOMAIN-KEYWORD,google,' + target
  ];

  // 移除冲突的 DIRECT 规则并去重
  var rules = config.rules || [];
  var kept = [];
  for (var k = 0; k < rules.length; k++) {
    var r = String(rules[k]);
    if (/google|gstatic|youtube|youtu\.be|ggpht|gvt[12]|deepmind|antigravity/i.test(r) && /,DIRECT(,|$)/i.test(r)) {
      continue;
    }
    if (/^DOMAIN(-SUFFIX|-KEYWORD)?,(googleapis\.com|google\.com|google\.com\.hk|google\.com\.tw|google\.co\.jp|googleusercontent\.com|googlevideo\.com|gstatic\.com|gvt1\.com|gvt2\.com|ggpht\.com|youtube\.com|youtu\.be|ytimg\.com|withgoogle\.com|deepmind\.com|deepmind\.google|antigravity\.google|google\.dev|ai\.google\.dev|notebooklm\.google|google),/i.test(r)) {
      continue;
    }
    kept.push(rules[k]);
  }

  config.rules = forcedGoogleAndKeep(forcedProxyRules, kept);
  return config;
}

function forcedGoogleAndKeep(head, tail) {
  return head.concat(tail);
}
