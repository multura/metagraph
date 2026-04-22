<?php
// Функция очистки HTML от XSS
function sanitizeHtml($html) {
    // Разрешенные теги
    $allowedTags = '<p><h1><h2><h3><h4><h5><h6><b><i><u><s><strong><em><a><img><ul><ol><li><blockquote><hr><pre><code><table><thead><tbody><tr><th><td><br><span><div>';
    
    // Удаляем все теги кроме разрешенных
    $html = strip_tags($html, $allowedTags);
    
    // Удаляем null bytes, табы и невидимые символы (обход через \x00, \t, \n внутри имён)
    $html = preg_replace('/[\x00-\x09\x0B\x0C\x0E-\x1F\x7F]/', '', $html);
    
    // Декодируем HTML-сущности чтобы предотвратить обход через кодирование
    $html = html_entity_decode($html, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    // После декодирования — повторно удаляем теги, которые могли появиться
    $html = strip_tags($html, $allowedTags);
    
    // Удаляем все атрибуты style (CSS инъекции: expression, -moz-binding, url(javascript:))
    $html = preg_replace('/\s+style\s*=\s*(["\'][^"\']*["\']|\S+)/i', '', $html);
    
    // Удаляем все on* атрибуты (onclick, onerror и т.д.)
    // Улучшенный regex: учитывает /, Unicode whitespace и невидимые разделители перед on*
    $html = preg_replace('#[\s/\x{00A0}\x{2000}-\x{200F}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]+on\w+\s*=\s*(["\'][^"\']*["\']|\S+)#iu', '', $html);
    
    // Удаляем опасные атрибуты: usemap, target (без rel=noopener)
    $html = preg_replace('/\s+usemap\s*=\s*(["\'][^"\']*["\']|\S+)/i', '', $html);
    
    // Добавляем rel="noopener noreferrer" ко всем <a target="_blank">
    $html = preg_replace_callback('/<a\s+[^>]*target\s*=\s*["\']_blank["\'][^>]*>/i', function($m) {
        $tag = $m[0];
        if (stripos($tag, 'rel=') === false) {
            $tag = str_ireplace('<a ', '<a rel="noopener noreferrer" ', $tag);
        } else {
            $tag = preg_replace('/rel\s*=\s*["\']([^"\']*)["\']/i', 'rel="$1 noopener noreferrer"', $tag);
        }
        return $tag;
    }, $html);
    
    // Удаляем javascript:, vbscript:, data: протоколы в href и src
    // Работает и с кавычками, и без них; учитывает пробельные символы внутри
    $dangerousSchemes = ['javascript', 'vbscript', 'data', 'mhtml'];
    foreach (['href', 'src'] as $attr) {
        foreach ($dangerousSchemes as $scheme) {
            // С кавычками: href="java\tscript:..." или href='javascript:...'
            // Учитываем пробельные символы внутри имени схемы (таб, пробел, нулевой байт)
            $html = preg_replace(
                '/\s+' . $attr . '\s*=\s*["\']\s*' . implode('\s*', str_split($scheme)) . '\s*:/i',
                ' ' . $attr . '="about:invalid',
                $html
            );
            // Без кавычек: href=javascript:...
            $html = preg_replace(
                '/\s+' . $attr . '\s*=\s*' . implode('\s*', str_split($scheme)) . '\s*:/i',
                ' ' . $attr . '="about:invalid',
                $html
            );
        }
    }
    
    return $html;
}

// CSRF-токен
session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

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

// Загрузка переводов
$translations = require __DIR__ . '/lang/' . $lang . '.php';

// CSP-заголовок для index.php
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://fonts.gstatic.com; font-src https://fonts.googleapis.com https://fonts.gstatic.com; img-src *;");

// Обработка сохранения статьи
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['title']) && isset($_POST['content'])) {
    // Проверка CSRF-токена
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $error = 'Ошибка безопасности: неверный CSRF-токен. Попробуйте снова.';
    } else {
        $title = trim($_POST['title']);
        $author = trim($_POST['author']);
        $content = sanitizeHtml($_POST['content']);
    
        if ($title && $content) {
        // Создаем директорию articles если не существует
            if (!is_dir('articles')) {
                mkdir('articles', 0755, true);
            }
        
        // Генерируем имя файла: title-author-dd-mm-yyyy-H-i-s.html
            $dateWithTime = date('d-m-Y-H-i-s');
            // Формат даты для отображения на странице (русский формат)
            $months = ['января', 'февраля', 'марта', 'апреля', 'мая', 'июня', 'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря'];
            $dateDisplay = date('d') . ' ' . $months[date('n') - 1] . ' ' . date('Y');
            $safeTitle = preg_replace('/[^a-zA-Z0-9а-яА-ЯёЁ\s-]/u', '', $title);
            $safeTitle = preg_replace('/\s+/', '-', $safeTitle);
            
            // Добавляем автора в имя файла, если указан
            $safeAuthor = '';
            if ($author) {
                $safeAuthor = preg_replace('/[^a-zA-Z0-9а-яА-ЯёЁ\s-]/u', '', $author);
                $safeAuthor = preg_replace('/\s+/', '-', $safeAuthor);
                $safeAuthor = '-' . $safeAuthor;
            }
            
            $filename = 'articles/' . $safeTitle . $safeAuthor . '-' . $dateWithTime . '.html';
            
            // Если файл уже существует, добавляем рандомное число (1-100)
            if (file_exists($filename)) {
                $random = rand(1, 100);
                $filename = 'articles/' . $safeTitle . $safeAuthor . '-' . $dateWithTime . '-' . $random . '.html';
            }
        
        // Сохраняем статью
            $html = '<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>' . htmlspecialchars($title) . ' - metagraph</title>
    <meta name="description" content="' . htmlspecialchars(substr(strip_tags($content), 0, 160)) . '">
    <meta name="keywords" content="article, blog, metagraph, ' . htmlspecialchars($title) . '">
    <meta name="author" content="' . ($author ? htmlspecialchars($author) : 'metagraph') . '">
    <meta name="robots" content="index, follow">
    <meta property="og:title" content="' . htmlspecialchars($title) . ' - metagraph">
    <meta property="og:description" content="' . htmlspecialchars(substr(strip_tags($content), 0, 160)) . '">
    <meta property="og:type" content="article">
    <meta property="og:locale" content="ru">
    <meta name="twitter:card" content="summary">
    <meta name="twitter:title" content="' . htmlspecialchars($title) . ' - metagraph">
    <meta name="twitter:description" content="' . htmlspecialchars(substr(strip_tags($content), 0, 160)) . '">
    <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\' https://fonts.googleapis.com https://fonts.gstatic.com; font-src https://fonts.googleapis.com https://fonts.gstatic.com; img-src *;">
    <link rel="stylesheet" href="../styles.css">
    <link href="https://fonts.googleapis.com/icon?family=Material+Icons" rel="stylesheet">
</head>
<body>
    <header>
        <h1>' . htmlspecialchars($title) . '</h1>
        ' . ($author ? '<p class="author">' . htmlspecialchars($author) . ' · ' . $dateDisplay . '</p>' : '<p class="author">' . $dateDisplay . '</p>') . '
        <hr>
    </header>
    ' . $content . '
    <br class="spacer">
    <a href="../index.php" class="metagraph-brand">metagraph</a>
    <script>
        (function() {
            function getCookie(name) {
                const value = "; " + document.cookie;
                const parts = value.split("; " + name + "=");
                if (parts.length === 2) return parts.pop().split(";").shift();
            }
            const lang = getCookie("lang");
            if (lang) {
                const link = document.querySelector(".metagraph-brand");
                if (link) {
                    link.href = "../index.php?lang=" + lang;
                }
            }
        })();
    </script>
</body>
</html>';
        
        // Добавляем CSP заголовок для статьи
        // (будет применен при просмотре статьи через PHP)
        
        // Проверяем размер статьи (максимум 32KB)
            if (strlen($html) > 32768) {
                $error = str_replace('{size}', round(strlen($html) / 1024, 2), $translations['error_size']);
            } else {
                file_put_contents($filename, $html);
            
            // Перенаправляем на созданную статью
                // Безопасный редирект — только на articles/ файлы
                if (strpos($filename, 'articles/') === 0 && strpos($filename, '..') === false) {
                    header('Location: ' . $filename);
                }
                exit;
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="<?php echo $lang; ?>">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>metagraph - <?php echo htmlspecialchars($translations['title']); ?></title>
    <meta name="description" content="metagraph - Simple article publishing platform with rich text editor. Create and publish articles with formatting options.">
    <meta name="keywords" content="article editor, rich text editor, publishing platform, blog, articles, writing">
    <meta name="author" content="metagraph">
    <meta name="robots" content="index, follow">
    <meta property="og:title" content="metagraph - <?php echo htmlspecialchars($translations['title']); ?>">
    <meta property="og:description" content="Simple article publishing platform with rich text editor.">
    <meta property="og:type" content="website">
    <meta property="og:locale" content="<?php echo $lang; ?>">
    <meta name="twitter:card" content="summary">
    <meta name="twitter:title" content="metagraph - <?php echo htmlspecialchars($translations['title']); ?>">
    <meta name="twitter:description" content="Simple article publishing platform with rich text editor.">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;600&family=Merriweather:wght@400;700&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/icon?family=Material+Icons" rel="stylesheet">
    <link rel="stylesheet" href="editor.css">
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
            <div class="header-links">
                <a href="https://github.com/multura/metagraph/" target="_blank" class="header-link"><?php echo htmlspecialchars($translations['source_code']); ?></a>
            </div>
            <h1><?php echo htmlspecialchars($translations['header']); ?> <span class="beta">β</span></h1>
        </header>
        
        <?php if (isset($error)): ?>
        <div style="background: #ffebee; color: #c62828; padding: 15px; margin-bottom: 20px; border: 1px solid #c62828;">
            <?php echo htmlspecialchars($error); ?>
        </div>
        <?php endif; ?>
        
        <form class="editor-form" method="POST" onsubmit="return confirm('Вы точно хотите опубликовать статью?');">
            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
            <div class="form-group">
                <label for="title"><?php echo htmlspecialchars($translations['form_title_label']); ?></label>
                <input type="text" id="title" name="title" placeholder="<?php echo htmlspecialchars($translations['form_title_placeholder']); ?>" required>
            </div>
            <div class="form-group">
                <label for="author"><?php echo htmlspecialchars($translations['form_author_label']); ?></label>
                <input type="text" id="author" name="author" placeholder="<?php echo htmlspecialchars($translations['form_author_placeholder']); ?>">
            </div>
            
            <div class="form-group">
                <label><?php echo htmlspecialchars($translations['form_content_label']); ?></label>
                <div class="toolbar">
                    <button type="button" id="btn-bold" onclick="toggleFormat('bold', this)" data-tooltip="Жирный"><span class="material-icons">format_bold</span></button>
                    <button type="button" id="btn-italic" onclick="toggleFormat('italic', this)" data-tooltip="Курсив"><span class="material-icons">format_italic</span></button>
                    <button type="button" id="btn-underline" onclick="toggleFormat('underline', this)" data-tooltip="Подчеркнутый"><span class="material-icons">format_underlined</span></button>
                    <button type="button" id="btn-strikethrough" onclick="toggleFormat('strikeThrough', this)" data-tooltip="Зачеркнутый"><span class="material-icons">strikethrough_s</span></button>
                    <span style="border-left: 1px solid #000; margin: 0 5px;"></span>
                    <button type="button" id="btn-h1" onclick="toggleFormatBlock('h1', this)" data-tooltip="Заголовок 1"><span class="material-icons">looks_one</span></button>
                    <button type="button" id="btn-h2" onclick="toggleFormatBlock('h2', this)" data-tooltip="Заголовок 2"><span class="material-icons">looks_two</span></button>
                    <button type="button" id="btn-h3" onclick="toggleFormatBlock('h3', this)" data-tooltip="Заголовок 3"><span class="material-icons">looks_3</span></button>
                    <button type="button" id="btn-p" onclick="toggleFormatBlock('p', this)" data-tooltip="Параграф"><span class="material-icons">short_text</span></button>
                    <span style="border-left: 1px solid #000; margin: 0 5px;"></span>
                    <button type="button" id="btn-ul" onclick="toggleFormat('insertUnorderedList', this)" data-tooltip="Маркированный список"><span class="material-icons">format_list_bulleted</span></button>
                    <button type="button" id="btn-ol" onclick="toggleFormat('insertOrderedList', this)" data-tooltip="Нумерованный список"><span class="material-icons">format_list_numbered</span></button>
                    <button type="button" id="btn-quote" onclick="toggleFormatBlock('blockquote', this)" data-tooltip="Цитата"><span class="material-icons">format_quote</span></button>
                    <span style="border-left: 1px solid #000; margin: 0 5px;"></span>
                    <button type="button" onclick="insertLink()" data-tooltip="Ссылка"><span class="material-icons">link</span></button>
                    <button type="button" onclick="insertImage()" data-tooltip="Изображение"><span class="material-icons">image</span></button>
                    <button type="button" onclick="insertHR()" data-tooltip="Разделитель"><span class="material-icons">horizontal_rule</span></button>
                    <button type="button" onclick="insertSymbol()" data-tooltip="Символ"><span class="material-icons">emoji_symbols</span></button>
                    <button type="button" onclick="insertColor()" data-tooltip="Цвет"><span class="material-icons">format_color_text</span></button>
                </div>
                <div id="color-panel" class="input-panel" style="display:none;">
                    <div class="color-presets">
                        <button type="button" class="color-preset" data-color="#000000" style="background: #000000;"></button>
                        <button type="button" class="color-preset" data-color="#ff0000" style="background: #ff0000;"></button>
                        <button type="button" class="color-preset" data-color="#00ff00" style="background: #00ff00;"></button>
                        <button type="button" class="color-preset" data-color="#0000ff" style="background: #0000ff;"></button>
                        <button type="button" class="color-preset" data-color="#ffff00" style="background: #ffff00;"></button>
                        <button type="button" class="color-preset" data-color="#ff00ff" style="background: #ff00ff;"></button>
                        <button type="button" class="color-preset" data-color="#00ffff" style="background: #00ffff;"></button>
                        <button type="button" class="color-preset" data-color="#ff6600" style="background: #ff6600;"></button>
                        <button type="button" class="color-preset" data-color="#9900ff" style="background: #9900ff;"></button>
                    </div>
                    <button type="button" id="color-cancel" class="panel-cancel"><span class="material-icons">close</span></button>
                </div>
                <div id="symbol-panel" class="input-panel" style="display:none;">
                    <input type="text" id="symbol-name-input" placeholder="Имя символа (напр. star, home, favorite)" autocomplete="off">
                    <a href="https://fonts.google.com/icons" target="_blank" class="symbol-link">Найти символ</a>
                    <button type="button" id="symbol-confirm" class="panel-confirm"><span class="material-icons">check</span></button>
                    <button type="button" id="symbol-cancel" class="panel-cancel"><span class="material-icons">close</span></button>
                </div>
                <div id="link-panel" class="input-panel" style="display:none;">
                    <input type="text" id="link-title-input" placeholder="Текст ссылки" autocomplete="off">
                    <input type="text" id="link-url-input" placeholder="https://example.com" autocomplete="off">
                    <button type="button" id="link-confirm" class="panel-confirm"><span class="material-icons">check</span></button>
                    <button type="button" id="link-cancel" class="panel-cancel"><span class="material-icons">close</span></button>
                </div>
                <div id="image-panel" class="input-panel" style="display:none;">
                    <input type="text" id="image-url-input" placeholder="https://example.com/image.jpg" autocomplete="off">
                    <input type="number" id="image-width-input" placeholder="Ширина (px)" autocomplete="off">
                    <input type="number" id="image-height-input" placeholder="Высота (px)" autocomplete="off">
                    <button type="button" id="image-confirm" class="panel-confirm"><span class="material-icons">check</span></button>
                    <button type="button" id="image-cancel" class="panel-cancel"><span class="material-icons">close</span></button>
                </div>
                <div id="editor" contenteditable="true" name="content"></div>
            </div>
            
            <button type="submit" class="submit-btn"><?php echo htmlspecialchars($translations['form_submit']); ?></button>
            <p class="tos-text"><?php echo htmlspecialchars($translations['tos_agreement']); ?> <a href="tos.php?lang=<?php echo $lang; ?>" target="_blank"><?php echo htmlspecialchars($translations['tos_link']); ?></a></p>
        </form>
    </div>
    
    <script>
        function formatText(command) {
            document.execCommand(command, false, null);
            document.getElementById('editor').focus();
        }
        
        function toggleFormat(command, button) {
            document.execCommand(command, false, null);
            document.getElementById('editor').focus();
            
            // Toggle button active state
            button.classList.toggle('active');
        }
        
        function toggleFormatBlock(tag, button) {
            const selection = window.getSelection();
            const selectedNode = selection.anchorNode;
            
            // Check if current selection is already the tag we want
            let currentTag = null;
            if (selectedNode) {
                let element = selectedNode.nodeType === 3 ? selectedNode.parentElement : selectedNode;
                while (element && element.id !== 'editor') {
                    if (element.tagName && element.tagName.toLowerCase() === tag) {
                        currentTag = tag;
                        break;
                    }
                    element = element.parentElement;
                }
            }
            
            // If already the same tag, convert to paragraph
            if (currentTag === tag) {
                document.execCommand('formatBlock', false, 'p');
                // Update active states
                document.querySelectorAll('.toolbar button').forEach(btn => {
                    if (btn.id.startsWith('btn-h') || btn.id === 'btn-p' || btn.id === 'btn-quote') {
                        btn.classList.remove('active');
                    }
                });
                document.getElementById('btn-p').classList.add('active');
            } else {
                document.execCommand('formatBlock', false, tag);
                // Remove active from all block buttons
                document.querySelectorAll('.toolbar button').forEach(btn => {
                    if (btn.id.startsWith('btn-h') || btn.id === 'btn-p' || btn.id === 'btn-quote') {
                        btn.classList.remove('active');
                    }
                });
                // Add active to current button
                button.classList.add('active');
            }
            
            document.getElementById('editor').focus();
        }
        
        function formatBlock(tag) {
            document.execCommand('formatBlock', false, tag);
            document.getElementById('editor').focus();
        }
        
        function isValidUrl(url) {
            return url && (url.startsWith('http://') || url.startsWith('https://'));
        }
        
        // Сохраняем текущее выделение перед показом prompt
        let savedRange = null;
        function saveSelection() {
            const sel = window.getSelection();
            if (sel.rangeCount > 0) {
                savedRange = sel.getRangeAt(0).cloneRange();
            }
        }
        function restoreSelection() {
            if (savedRange) {
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(savedRange);
            }
        }

        function closeAllPanels() {
            document.getElementById('link-panel').style.display = 'none';
            document.getElementById('image-panel').style.display = 'none';
            document.getElementById('symbol-panel').style.display = 'none';
            document.getElementById('color-panel').style.display = 'none';
        }

        function insertLink() {
            const panel = document.getElementById('link-panel');
            if (panel.style.display === 'flex') {
                closeAllPanels();
                document.getElementById('editor').focus();
                return;
            }
            closeAllPanels();
            const editor = document.getElementById('editor');
            editor.focus();
            saveSelection();
            const input = document.getElementById('link-url-input');
            document.getElementById('link-title-input').value = '';
            input.value = '';
            panel.style.display = 'flex';
            input.focus();
        }

        function confirmLink() {
            const editor = document.getElementById('editor');
            const urlInput = document.getElementById('link-url-input');
            const titleInput = document.getElementById('link-title-input');
            const url = urlInput.value.trim();
            const title = titleInput.value.trim();
            closeAllPanels();
            if (url && isValidUrl(url)) {
                editor.focus();
                restoreSelection();
                const hasSelection = window.getSelection().toString().length > 0;
                if (hasSelection && !title) {
                    document.execCommand('createLink', false, url);
                } else {
                    const linkText = title || url;
                    const escapedUrl = url.replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
                    const escapedText = linkText.replace(/</g, '&lt;').replace(/>/g, '&gt;');
                    document.execCommand('insertHTML', false, '<a href="' + escapedUrl + '">' + escapedText + '</a>');
                }
            } else if (url) {
                alert('Ссылка должна начинаться с http:// или https://');
            }
            editor.focus();
        }

        function insertImage() {
            const panel = document.getElementById('image-panel');
            if (panel.style.display === 'flex') {
                closeAllPanels();
                document.getElementById('editor').focus();
                return;
            }
            closeAllPanels();
            const editor = document.getElementById('editor');
            editor.focus();
            saveSelection();
            const input = document.getElementById('image-url-input');
            panel.style.display = 'flex';
            input.value = '';
            input.focus();
        }

        function confirmImage() {
            const editor = document.getElementById('editor');
            const urlInput = document.getElementById('image-url-input');
            const widthInput = document.getElementById('image-width-input');
            const heightInput = document.getElementById('image-height-input');
            const url = urlInput.value.trim();
            const width = widthInput.value.trim();
            const height = heightInput.value.trim();
            closeAllPanels();
            if (url && isValidUrl(url)) {
                editor.focus();
                restoreSelection();
                let imgHtml = '<img src="' + url + '"';
                if (width) imgHtml += ' width="' + width + '"';
                if (height) imgHtml += ' height="' + height + '"';
                imgHtml += '>';
                document.execCommand('insertHTML', false, imgHtml);
            } else if (url) {
                alert('URL изображения должен начинаться с http:// или https://');
            }
            editor.focus();
        }

        function insertSymbol() {
            const panel = document.getElementById('symbol-panel');
            if (panel.style.display === 'flex') {
                closeAllPanels();
                document.getElementById('editor').focus();
                return;
            }
            closeAllPanels();
            const editor = document.getElementById('editor');
            editor.focus();
            saveSelection();
            const input = document.getElementById('symbol-name-input');
            panel.style.display = 'flex';
            input.value = '';
            input.focus();
        }

        function confirmSymbol() {
            const editor = document.getElementById('editor');
            const input = document.getElementById('symbol-name-input');
            const name = input.value.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
            closeAllPanels();
            if (name) {
                editor.focus();
                restoreSelection();
                document.execCommand('insertHTML', false, '<span class="material-icons">' + name + '</span>');
                // Проверяем что иконка отобразилась (не содержит текст)
                setTimeout(function() {
                    const icons = editor.querySelectorAll('.material-icons');
                    icons.forEach(function(icon) {
                        // Если иконка не существует, Material Icons показывает текст имени
                        if (icon.textContent === name) {
                            icon.remove();
                            alert('Иконка "' + name + '" не найдена. Проверьте правильность имени.');
                        }
                        // Удаляем пустые текстовые узлы после вставки
                        let next = icon.nextSibling;
                        while (next && (next.nodeType === 3 && next.textContent.trim() === '')) {
                            next.parentNode.removeChild(next);
                            next = icon.nextSibling;
                        }
                    });
                }, 100);
            } else {
                alert('Введите имя иконки');
            }
            editor.focus();
        }

        function insertColor() {
            const panel = document.getElementById('color-panel');
            if (panel.style.display === 'flex') {
                closeAllPanels();
                document.getElementById('editor').focus();
                return;
            }
            closeAllPanels();
            const editor = document.getElementById('editor');
            editor.focus();
            saveSelection();
            panel.style.display = 'flex';
        }

        function confirmColor(color) {
            const editor = document.getElementById('editor');
            closeAllPanels();
            editor.focus();
            restoreSelection();
            document.execCommand('foreColor', false, color);
        }

        // Обработчики панелей
        document.getElementById('link-confirm').addEventListener('click', confirmLink);
        document.getElementById('link-cancel').addEventListener('click', function() { closeAllPanels(); document.getElementById('editor').focus(); });
        document.getElementById('image-confirm').addEventListener('click', confirmImage);
        document.getElementById('image-cancel').addEventListener('click', function() { closeAllPanels(); document.getElementById('editor').focus(); });
        document.getElementById('symbol-confirm').addEventListener('click', confirmSymbol);
        document.getElementById('symbol-cancel').addEventListener('click', function() { closeAllPanels(); document.getElementById('editor').focus(); });
        document.querySelectorAll('.color-preset').forEach(function(btn) {
            btn.addEventListener('click', function() {
                confirmColor(this.dataset.color);
            });
        });
        document.getElementById('color-cancel').addEventListener('click', function() { closeAllPanels(); document.getElementById('editor').focus(); });
        document.getElementById('link-url-input').addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); confirmLink(); } if (e.key === 'Escape') { closeAllPanels(); document.getElementById('editor').focus(); } });
        document.getElementById('link-title-input').addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); confirmLink(); } if (e.key === 'Escape') { closeAllPanels(); document.getElementById('editor').focus(); } });
        document.getElementById('image-url-input').addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); confirmImage(); } if (e.key === 'Escape') { closeAllPanels(); document.getElementById('editor').focus(); } });
        document.getElementById('symbol-name-input').addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); confirmSymbol(); } if (e.key === 'Escape') { closeAllPanels(); document.getElementById('editor').focus(); } });
        
        function insertBlockquote() {
            document.execCommand('formatBlock', false, 'blockquote');
            document.getElementById('editor').focus();
            
            // Activate quote button
            document.getElementById('btn-quote').classList.add('active');
        }
        
        function insertHR() {
            document.execCommand('insertHorizontalRule', false, null);
            document.getElementById('editor').focus();
        }
        
        // Обработка удаления внутри material-icons span
        document.getElementById('editor').addEventListener('keydown', function(e) {
            if (e.key === 'Backspace' || e.key === 'Delete') {
                const sel = window.getSelection();
                if (sel.rangeCount > 0) {
                    const node = sel.anchorNode;
                    const span = node.nodeType === 3 ? node.parentElement : node;
                    if (span.classList && span.classList.contains('material-icons')) {
                        e.preventDefault();
                        span.remove();
                    }
                }
            }
        });

        // Предупреждение о несохраненных изменениях
        let hasUnsavedChanges = false;
        const editor = document.getElementById('editor');
        const initialContent = editor.innerHTML;
        
        editor.addEventListener('input', function() {
            hasUnsavedChanges = editor.innerHTML !== initialContent;
        });
        
        window.addEventListener('beforeunload', function(e) {
            if (hasUnsavedChanges) {
                e.preventDefault();
                e.returnValue = '';
                return '';
            }
        });
        
        // Сброс флага после успешной отправки
        document.querySelector('.editor-form').addEventListener('submit', function(e) {
            hasUnsavedChanges = false;
        });

        // Сохраняем содержимое редактора перед отправкой формы
        document.querySelector('.editor-form').addEventListener('submit', function(e) {
            const editor = document.getElementById('editor');
            const content = editor.innerHTML;
            
            // Создаем скрытое поле для контента
            const hiddenInput = document.createElement('input');
            hiddenInput.type = 'hidden';
            hiddenInput.name = 'content';
            hiddenInput.value = content;
            this.appendChild(hiddenInput);
        });
    </script>
</body>
</html>
