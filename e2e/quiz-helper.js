// Shared arithmetic quiz solver mirroring internal/challenge/quiz.go templates.
const NUM_WORDS = {
  one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16,
  seventeen: 17, eighteen: 18, nineteen: 19, twenty: 20,
};

function solveEnglishQuiz(question) {
  const q = question.trim();
  let m;
  if ((m = q.match(/^What is (\d+) plus (\d+)\?$/))) return Number(m[1]) + Number(m[2]);
  if ((m = q.match(/^What is (\d+) minus (\d+)\?$/))) return Number(m[1]) - Number(m[2]);
  if ((m = q.match(/^A basket holds (\d+) apples and you put (\d+) more in\./))) return Number(m[1]) + Number(m[2]);
  if ((m = q.match(/^How many letters are in the word "([a-z]+)"\? Add (\d+) to that number\.$/))) {
    return m[1].length + Number(m[2]);
  }
  if ((m = q.match(/^What is ([a-z]+) plus (\d+)\?$/)) && NUM_WORDS[m[1]]) return NUM_WORDS[m[1]] + Number(m[2]);
  if ((m = q.match(/^What is (\d+) minus ([a-z]+)\?$/)) && NUM_WORDS[m[2]]) return Number(m[1]) - NUM_WORDS[m[2]];
  throw new Error(`unrecognised quiz question: ${JSON.stringify(q)}`);
}

module.exports = { solveEnglishQuiz, NUM_WORDS };
