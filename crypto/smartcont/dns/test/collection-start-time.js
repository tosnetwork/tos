// The auction start time is Collection storage chosen at deployment. These
// cases run two Collections that differ only in that value and check that it
// alone decides when registration opens, what a label costs, and which start
// time the deployed Domain Item is told.
const {funcer} = require("./funcer");
const {
    makeStorageCollection, FC_COLLECTION, TOS, USER_ADDRESS, MONTH,
    AUCTION_START_TIME, AUCTION_START_TIME_EARLY
} = require("./utils");

const late = () => makeStorageCollection({auctionStartTime: AUCTION_START_TIME});
const early = () => makeStorageCollection({auctionStartTime: AUCTION_START_TIME_EARLY});

// floor(1000e9 * 0.9^7) with the contract's per-step floor division
const FOUR_CHAR_PRICE_AFTER_7_MONTHS = 478296900000;

const register = ({data, time, amount, label, exitCode, startInMessage}) => {
    const msg = {
        "data": data,
        "time": time,
        "sender": '0:' + USER_ADDRESS,
        "amount": amount,
        "body": [
            'uint32', 0,
            'string', label,
        ],
        "new_data": data,
        "exit_code": exitCode || 0,
    };
    if (!exitCode) {
        // the deployment message: StateInit of the item, and a body that
        // carries the registrant, this Collection's own start time, the label
        msg.out_msgs = [{
            "type": "Internal",
            "stateInit": true,
            "amount": 0,
            "sendMode": 64,
            "body": [
                'Address', '0:' + USER_ADDRESS,
                'uint64', startInMessage,
                'cell', ['string', label],
            ],
        }];
    }
    return msg;
};

funcer({'logVmOps': false, 'logFiftCode': false}, {
    'path': './func/',
    'fc': FC_COLLECTION,
    'data': late(),
    'in_msgs': [
        // ---- registration is refused up to and including the start instant ----
        register({data: late(), time: AUCTION_START_TIME - 1, amount: 1000 * TOS, label: 'aaaa', exitCode: 199}),
        register({data: late(), time: AUCTION_START_TIME, amount: 1000 * TOS, label: 'aaaa', exitCode: 199}),
        // ---- and accepted one second later, telling the item the same start ----
        register({data: late(), time: AUCTION_START_TIME + 1, amount: 1000 * TOS, label: 'aaaa', startInMessage: AUCTION_START_TIME}),

        // ---- the same instants against a Collection deployed with an earlier start ----
        register({data: early(), time: AUCTION_START_TIME_EARLY, amount: 1000 * TOS, label: 'aaaa', exitCode: 199}),
        register({data: early(), time: AUCTION_START_TIME_EARLY + 1, amount: 1000 * TOS, label: 'aaaa', startInMessage: AUCTION_START_TIME_EARLY}),
        // open while the later Collection is still closed
        register({data: early(), time: AUCTION_START_TIME - 1, amount: 1000 * TOS, label: 'aaaa', startInMessage: AUCTION_START_TIME_EARLY}),

        // ---- same label, same instant, different start time => different price ----
        // seven 30-day months into the early Collection's decay
        register({data: early(), time: AUCTION_START_TIME + 1, amount: FOUR_CHAR_PRICE_AFTER_7_MONTHS, label: 'aaaa', startInMessage: AUCTION_START_TIME_EARLY}),
        register({data: early(), time: AUCTION_START_TIME + 1, amount: FOUR_CHAR_PRICE_AFTER_7_MONTHS - 1, label: 'aaaa', exitCode: 204}),
        // the later Collection is in month zero: the early Collection's price is not enough
        register({data: late(), time: AUCTION_START_TIME + 1, amount: FOUR_CHAR_PRICE_AFTER_7_MONTHS, label: 'aaaa', exitCode: 204}),
        register({data: late(), time: AUCTION_START_TIME + 1, amount: 1000 * TOS - 1, label: 'aaaa', exitCode: 204}),
        // one second before a month boundary the previous month's price still applies
        register({data: early(), time: AUCTION_START_TIME_EARLY + MONTH - 1, amount: 1000 * TOS - 1, label: 'aaaa', exitCode: 204}),
        register({data: early(), time: AUCTION_START_TIME_EARLY + MONTH, amount: 900 * TOS, label: 'aaaa', startInMessage: AUCTION_START_TIME_EARLY}),
    ],
    "get_methods": [
        {
            "name": "get_auction_start_time",
            "data": late(),
            "args": [],
            "output": [["int", AUCTION_START_TIME]]
        },
        {
            "name": "get_auction_start_time",
            "data": early(),
            "args": [],
            "output": [["int", AUCTION_START_TIME_EARLY]]
        },
    ],
});
