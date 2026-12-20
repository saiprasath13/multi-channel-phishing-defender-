# Message text training data

`SMSSpamCollection` is the UCI SMS Spam Collection, containing 5,574 labeled
English SMS messages (`ham` and `spam`).

Source: Almeida, T. & Hidalgo, J. (2011). *SMS Spam Collection*. UCI Machine
Learning Repository. https://doi.org/10.24432/C5CC84

The dataset is licensed under Creative Commons Attribution 4.0 International
(CC BY 4.0). This project uses it to train a text spam-likelihood baseline.
Spam is not synonymous with phishing; the API therefore reports the model's
`spam_probability` separately and combines it with explicit message-risk
indicators for the SAFE/SUSPICIOUS/PHISHING decision.
