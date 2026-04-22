<?php
session_start();

// Определение системного языка из Accept-Language
function detectSystemLanguage() {
    if (!isset($_SERVER['HTTP_ACCEPT_LANGUAGE'])) {
        return 'en';
    }
    
    $acceptLang = $_SERVER['HTTP_ACCEPT_LANGUAGE'];
    $langs = [];
    
    // Парсим Accept-Language заголовок
    preg_match_all('/([a-z]{2}(?:-[A-Z]{2})?)(?:;q=([0-9.]+))?/i', $acceptLang, $matches);
    
    foreach ($matches[1] as $i => $langCode) {
        $priority = isset($matches[2][$i]) ? floatval($matches[2][$i]) : 1.0;
        $langs[strtolower($langCode)] = $priority;
    }
    
    // Сортируем по приоритету
    arsort($langs);
    
    // Карта соответствия системных языков нашим языкам
    $langMap = [
        'en' => 'en',
        'en-us' => 'en',
        'en-gb' => 'en',
        'ru' => 'ru',
        'ru-ru' => 'ru',
        'uk' => 'ua',
        'uk-ua' => 'ua',
        'ja' => 'ja',
        'ja-jp' => 'ja',
    ];
    
    // Ищем первый поддерживаемый язык
    foreach (array_keys($langs) as $browserLang) {
        if (isset($langMap[$browserLang])) {
            return $langMap[$browserLang];
        }
    }
    
    return 'en';
}

// Определение языка
$systemLang = detectSystemLanguage();
$lang = $_GET['lang'] ?? $_COOKIE['lang'] ?? $_SESSION['lang'] ?? $systemLang;
$lang = in_array($lang, ['ru', 'en', 'ua', 'ja']) ? $lang : 'en';
$_SESSION['lang'] = $lang;
setcookie('lang', $lang, time() + (86400 * 30), '/'); // Сохранить на 30 дней
$translations = require __DIR__ . '/lang/' . $lang . '.php';
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo htmlspecialchars($translations['tos_title']); ?> - metagraph</title>
    <meta name="description" content="Terms of Service for metagraph - Rules and guidelines for using the article publishing platform.">
    <meta name="keywords" content="terms of service, tos, policy, guidelines, metagraph, article publishing">
    <meta name="author" content="metagraph">
    <meta name="robots" content="index, follow">
    <meta property="og:title" content="<?php echo htmlspecialchars($translations['tos_title']); ?> - metagraph">
    <meta property="og:description" content="Terms of Service for metagraph - Rules and guidelines for using the article publishing platform.">
    <meta property="og:type" content="website">
    <meta property="og:locale" content="<?php echo $lang; ?>">
    <meta name="twitter:card" content="summary">
    <meta name="twitter:title" content="<?php echo htmlspecialchars($translations['tos_title']); ?> - metagraph">
    <meta name="twitter:description" content="Terms of Service for metagraph - Rules and guidelines for using the article publishing platform.">
    <link rel="stylesheet" href="styles.css">
</head>
<body>
    <div class="container">
        <header>
            <div class="lang-switcher">
                <a href="?lang=en" class="<?php echo $lang === 'en' ? 'active' : ''; ?>">EN</a>
                <a href="?lang=ru" class="<?php echo $lang === 'ru' ? 'active' : ''; ?>">RU</a>
                <a href="?lang=ua" class="<?php echo $lang === 'ua' ? 'active' : ''; ?>">UA</a>
                <a href="?lang=ja" class="<?php echo $lang === 'ja' ? 'active' : ''; ?>">JA</a>
            </div>
            <h1><?php echo htmlspecialchars($translations['tos_title']); ?></h1>
            <hr>
        </header>
        <article>
            <h2><?php echo htmlspecialchars($translations['tos_h1']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p1']); ?></p>
            
            <h2><?php echo htmlspecialchars($translations['tos_h2']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p2']); ?></p>
            
            <h2><?php echo htmlspecialchars($translations['tos_h3']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p3']); ?></p>
            <ul>
                <li><?php echo htmlspecialchars($translations['tos_li1']); ?></li>
                <li><?php echo htmlspecialchars($translations['tos_li2']); ?></li>
                <li><?php echo htmlspecialchars($translations['tos_li3']); ?></li>
                <li><?php echo htmlspecialchars($translations['tos_li4']); ?></li>
                <li><?php echo htmlspecialchars($translations['tos_li5']); ?></li>
            </ul>
            
            <h2><?php echo htmlspecialchars($translations['tos_h4']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p4']); ?></p>
            
            <h2><?php echo htmlspecialchars($translations['tos_h5']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p5']); ?></p>
            
            <h2><?php echo htmlspecialchars($translations['tos_h6']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p6']); ?></p>
            
            <h2><?php echo htmlspecialchars($translations['tos_h7']); ?></h2>
            <p><?php echo htmlspecialchars($translations['tos_p7']); ?></p>
        </article>
        
        <br class="spacer">
        <a href="index.php?lang=<?php echo $lang; ?>" class="metagraph-brand">metagraph</a>
    </div>
</body>
</html>
