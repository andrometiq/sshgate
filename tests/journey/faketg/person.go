package faketg

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	tg "github.com/go-telegram-bot-api/telegram-bot-api/v5"
)

// These methods are the person at the phone, for a test in this process. Admin
// is for a controller in another one.

// Messages is the chat as the person sees it now, oldest message first.
func (s *Service) Messages() []tg.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.SortedFunc(maps.Values(s.messages), func(a, b tg.Message) int { return cmp.Compare(a.MessageID, b.MessageID) })
}

// Failures are the requests of the bot that Telegram would have refused.
func (s *Service) Failures() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.failures)
}

// Say sends text to the bot, as a command if it starts with a slash.
func (s *Service) Say(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextMessage++
	m := &tg.Message{MessageID: s.nextMessage, From: &tg.User{ID: s.userID, FirstName: "Operator"}, Chat: &tg.Chat{ID: s.userID, Type: "private"}, Text: text}
	if strings.HasPrefix(text, "/") {
		command, _, _ := strings.Cut(text, " ")
		m.Entities = []tg.MessageEntity{{Type: "bot_command", Offset: 0, Length: len(command)}}
	}
	s.enqueue(tg.Update{Message: m})
}

// Tap presses the button that starts with label, on the message as m shows it:
// a phone may still show an older one. It returns the ID for Answer.
func (s *Service) Tap(m tg.Message, label string) (string, error) {
	if m.ReplyMarkup == nil {
		return "", errors.New("faketg: the message has no buttons")
	}
	for _, button := range slices.Concat(m.ReplyMarkup.InlineKeyboard...) {
		if !strings.HasPrefix(button.Text, label) || button.CallbackData == nil {
			continue
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		id := fmt.Sprintf("tap-%d", s.nextUpdate+1)
		s.issued[id] = true
		s.enqueue(tg.Update{CallbackQuery: &tg.CallbackQuery{ID: id, From: &tg.User{ID: s.userID, FirstName: "Operator"}, Message: &m, ChatInstance: "journey", Data: *button.CallbackData}})
		return id, nil
	}
	return "", fmt.Errorf("faketg: no button starts with %q", label)
}

// Answer is what the bot told the person about a tap, once it has.
func (s *Service) Answer(id string) (text string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.events {
		if e.Method == "answerCallbackQuery" && e.Fields["callback_query_id"] == id {
			return e.Fields["text"], true
		}
	}
	return "", false
}
