// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Store child window object which will display slides with notes
var notesWindow = null;
var presenterTimerElapsed = 0;
var presenterTimerStartedAt = null;
var presenterTimerInterval = null;

var isParentWindow = window.parent == window;

// When parent window closes, clear storage and close child window
if (isParentWindow) {
  window.onbeforeunload = function() {
    localStorage.clear();
    if (notesWindow) notesWindow.close();
  };
}

function toggleNotesWindow() {
  if (!isParentWindow) return;
  if (notesWindow && !notesWindow.closed) {
    notesWindow.close();
    notesWindow = null;
    return;
  }

  initNotes();
}

// Create an unique key for the local storage so we don't mix the
// destSlide of different presentations. For golang.org/issue/24688.
function destSlideKey() {
  var key = '';
  if (notesWindow) {
    var slides = notesWindow.document.getElementById('presenter-slides');
    key = slides.src.split('#')[0];
  } else {
    key = window.location.href.split('#')[0];
  }
  return 'destSlide:' + key;
}

function initNotes() {
  notesWindow = window.open('', '', 'width=1000,height=700');
  var w = notesWindow;
  var slidesUrl = window.location.href;

  w.document.write('<!doctype html><html><head></head><body></body></html>');

  w.document.title = window.document.title;

  var slides = w.document.createElement('iframe');
  slides.id = 'presenter-slides';
  function fitPresenterSlides() {
    if (typeof slides.contentWindow.scaleSlidesToViewport === 'function') {
      slides.contentWindow.scaleSlidesToViewport();
    }
  }
  slides.addEventListener('load', function() {
    slides.contentDocument.body.classList.add('presenter-preview');
    fitPresenterSlides();
  });
  slides.src = slidesUrl;
  w.document.body.appendChild(slides);
  var previewObserver = new w.ResizeObserver(fitPresenterSlides);
  previewObserver.observe(slides);
  w.addEventListener('unload', function() {
    previewObserver.disconnect();
  });

  var curSlide = parseInt(localStorage.getItem(destSlideKey()), 10);
  var formattedNotes = '';
  var section = sections[curSlide - 1];
  // curSlide is 0 when initialized from the first page of slides.
  // Check if section is valid before retrieving Notes.
  if (section) {
    formattedNotes = formatNotes(section.Notes);
  } else if (curSlide == 0) {
    formattedNotes = formatNotes(titleNotes);
  }

  // setTimeout needed for Firefox
  setTimeout(function() {
    slides.focus();
  }, 100);

  var notes = w.document.createElement('div');
  notes.id = 'presenter-notes';
  notes.innerHTML = formattedNotes;
  w.document.body.appendChild(notes);

  var timer = w.document.createElement('div');
  timer.id = 'presenter-timer';

  var timerLabel = w.document.createElement('span');
  timerLabel.id = 'presenter-timer-label';
  timerLabel.textContent = 'Elapsed';
  timer.appendChild(timerLabel);

  var timerDisplay = w.document.createElement('time');
  timerDisplay.id = 'presenter-timer-display';
  timerDisplay.setAttribute('role', 'timer');
  timerDisplay.setAttribute('aria-live', 'off');
  timerDisplay.textContent = '00:00';
  timer.appendChild(timerDisplay);

  var timerToggle = w.document.createElement('button');
  timerToggle.id = 'presenter-timer-toggle';
  timerToggle.type = 'button';
  timerToggle.textContent = 'Pause';
  timer.appendChild(timerToggle);

  var timerReset = w.document.createElement('button');
  timerReset.id = 'presenter-timer-reset';
  timerReset.type = 'button';
  timerReset.textContent = 'Reset';
  timer.appendChild(timerReset);

  w.document.body.appendChild(timer);

  w.document.close();

  function addPresenterNotesStyle() {
    var el = w.document.createElement('link');
    el.rel = 'stylesheet';
    el.type = 'text/css';
    el.href = PERMANENT_URL_PREFIX + 'notes.css?v=presenter-timer-2';
    el.addEventListener('load', fitPresenterSlides);
    w.document.querySelector('head').appendChild(el);
  }

  addPresenterNotesStyle();

  timerToggle.addEventListener('click', togglePresenterTimer, false);
  timerReset.addEventListener('click', resetPresenterTimer, false);
  startPresenterTimer();

  // Add listener on notesWindow to update notes when triggered from
  // parent window
  w.addEventListener('storage', updateNotes, false);
}

function formatNotes(notes) {
  var formattedNotes = '';
  if (notes) {
    for (var i = 0; i < notes.length; i++) {
      formattedNotes = formattedNotes + '<p>' + notes[i] + '</p>';
    }
  }
  return formattedNotes;
}

function formatElapsedTime(milliseconds) {
  var totalSeconds = Math.floor(milliseconds / 1000);
  var minutes = Math.floor(totalSeconds / 60);
  var seconds = totalSeconds % 60;
  return (minutes < 10 ? '0' : '') + minutes + ':' + (seconds < 10 ? '0' : '') + seconds;
}

function updatePresenterTimer() {
  if (!notesWindow || notesWindow.closed) {
    if (presenterTimerInterval !== null) {
      window.clearInterval(presenterTimerInterval);
      presenterTimerInterval = null;
    }
    return;
  }

  var display = notesWindow.document.getElementById('presenter-timer-display');
  if (!display) return;

  var elapsed = presenterTimerElapsed;
  if (presenterTimerStartedAt !== null) {
    elapsed += Date.now() - presenterTimerStartedAt;
  }
  display.textContent = formatElapsedTime(elapsed);

  var toggle = notesWindow.document.getElementById('presenter-timer-toggle');
  if (toggle) {
    toggle.textContent = presenterTimerStartedAt === null ? 'Start' : 'Pause';
  }
}

function startPresenterTimer() {
  if (presenterTimerStartedAt === null) {
    presenterTimerStartedAt = Date.now();
  }
  if (presenterTimerInterval === null) {
    presenterTimerInterval = window.setInterval(updatePresenterTimer, 250);
  }
  updatePresenterTimer();
}

function pausePresenterTimer() {
  if (presenterTimerStartedAt !== null) {
    presenterTimerElapsed += Date.now() - presenterTimerStartedAt;
    presenterTimerStartedAt = null;
  }
  if (presenterTimerInterval !== null) {
    window.clearInterval(presenterTimerInterval);
    presenterTimerInterval = null;
  }
  updatePresenterTimer();
}

function togglePresenterTimer() {
  if (presenterTimerStartedAt === null) {
    startPresenterTimer();
  } else {
    pausePresenterTimer();
  }
}

function resetPresenterTimer() {
  presenterTimerElapsed = 0;
  if (presenterTimerStartedAt !== null) {
    presenterTimerStartedAt = Date.now();
  }
  updatePresenterTimer();
}

function updateNotes() {
  // When triggered from parent window, notesWindow is null
  // The storage event listener on notesWindow will update notes
  if (!notesWindow) return;
  var destSlide = parseInt(localStorage.getItem(destSlideKey()), 10);
  var section = sections[destSlide - 1];
  var el = notesWindow.document.getElementById('presenter-notes');

  if (!el) return;

  if (section && section.Notes) {
    el.innerHTML = formatNotes(section.Notes);
  } else if (destSlide == 0) {
    el.innerHTML = formatNotes(titleNotes);
  } else {
    el.innerHTML = '';
  }
}

/* Playground syncing */

// When presenter notes are enabled, playground click handlers are
// stored here to sync click events on the correct playground
var playgroundHandlers = { onRun: [], onKill: [], onClose: [] };

function updatePlay(e) {
  var i = localStorage.getItem('play-index');

  switch (e.key) {
    case 'play-index':
      return;
    case 'play-action':
      // Sync 'run', 'kill', 'close' actions
      var action = localStorage.getItem('play-action');
      playgroundHandlers[action][i](e);
      return;
    case 'play-code':
      // Sync code editing
      var play = document.querySelectorAll('div.playground')[i];
      play.innerHTML = localStorage.getItem('play-code');
      return;
    case 'output-style':
      // Sync resizing of playground output
      var out = document.querySelectorAll('.output')[i];
      out.style = localStorage.getItem('output-style');
      return;
  }
}

// Reset 'run', 'kill', 'close' storage items when synced
// so that successive actions can be synced correctly
function updatePlayStorage(action, index, e) {
  localStorage.setItem('play-index', index);

  if (localStorage.getItem('play-action') === action) {
    // We're the receiving window, and the message has been received
    localStorage.removeItem('play-action');
  } else {
    // We're the triggering window, send the message
    localStorage.setItem('play-action', action);
  }

  if (action === 'onRun') {
    if (localStorage.getItem('play-shiftKey') === 'true') {
      localStorage.removeItem('play-shiftKey');
    } else if (e.shiftKey) {
      localStorage.setItem('play-shiftKey', e.shiftKey);
    }
  }
}
